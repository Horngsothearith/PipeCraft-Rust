use crate::context;
use crate::database;
use crate::db_schema::DbColumnSpec;
use crate::delimited;
use crate::error::{CancelFlag, FlowError, FlowResult};
use crate::extra;
use crate::graph::ExecutionGraph;
use crate::project::{require_component, Project, Step, MAX_STEPS};
use crate::records;
use crate::table::{format_decimal, parse_strict_decimal, Snapshot, Table, MAX_CELL};
use crate::workbook;
use crate::workspace::{check_name, PendingExport, Workspace};
use ahash::{AHashMap, AHashSet};
use rust_decimal::Decimal;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

pub const SAMPLE_CSV: &str = "Order,Region,Item,Units,Amount,Status\n\
101,North,Notebook,3,36,Paid\n\
102,South,Pen,5,15,Paid\n\
103,West,Folder,2,18,Pending\n\
104,East,Marker,4,20,Paid\n\
105,North,Pen,2,6,Pending\n\
106,West,Notebook,2,24,Paid\n\
107,South,Folder,3,27,Paid\n\
108,East,Pen,5,15,Paid\n\
109,North,Folder,4,36,Paid\n\
110,South,Marker,7,35,Pending\n\
111,East,Notebook,1,12,Paid\n\
112,West,Marker,3,15,Paid";

#[derive(Clone, Debug)]
pub enum RunEvent {
    StepStarted {
        step_index: usize,
    },
    StepProgress {
        step_index: usize,
        rows: usize,
        total: Option<usize>,
    },
    StepFinished {
        step_index: usize,
        step_key: String,
        frame: Snapshot,
        rejected: Option<Snapshot>,
        elapsed_us: u128,
    },
    StepFailed {
        step_index: usize,
        message: String,
    },
}

#[derive(Clone, Debug, Default)]
pub struct RunResult {
    pub frames: Vec<Option<Snapshot>>,
    pub error: Option<String>,
    pub exported_file: Option<String>,
    pub exported_files: Vec<String>,
    pub db_writes: Vec<String>,
    pub failed_index: isize,
    pub rejected: AHashMap<String, Snapshot>,
    pub order: Vec<usize>,
    pub elapsed_ms: u128,
    pub elapsed_us: u128,
}

pub fn run_project(
    workspace: &Workspace,
    project: &Project,
    export: bool,
    cancel: &CancelFlag,
) -> RunResult {
    run_project_with_progress(workspace, project, export, cancel, |_| {})
}

pub fn run_project_with_progress<F>(
    workspace: &Workspace,
    project: &Project,
    export: bool,
    cancel: &CancelFlag,
    mut on_event: F,
) -> RunResult
where
    F: FnMut(RunEvent),
{
    let start = std::time::Instant::now();
    let mut result = RunResult {
        failed_index: -1,
        ..Default::default()
    };

    let mut data = project.clone();
    if let Err((msg, bad)) = context::resolve_project(&mut data) {
        if bad >= 0 {
            on_event(RunEvent::StepFailed {
                step_index: bad as usize,
                message: msg.clone(),
            });
        }
        result.error = Some(msg);
        result.failed_index = bad;
        result.elapsed_us = start.elapsed().as_micros();
        result.elapsed_ms = result.elapsed_us / 1000;
        return result;
    }

    if data.version == 2 && data.steps.len() <= MAX_STEPS {
        result.frames = vec![None; data.steps.len()];
    }

    let outcome = (|| -> FlowResult<()> {
        data.validate_header()?;
        if data.steps.is_empty() {
            return Err(FlowError::invalid("Add a source first."));
        }
        // Reject the entire desktop run before evaluating any other branch
        // with side effects. The private agent uses stage_database_project.
        if export {
            if let Some(index) = data.steps.iter().position(|step| {
                step.id == "dbOutput"
                    && step.values.get(2).map(String::as_str) == Some(crate::project::UPSERT_BY_KEY)
            }) {
                result.failed_index = index as isize;
                return Err(FlowError::invalid(database::PRIVATE_UPSERT_ONLY));
            }
        }
        if data.version == 2 {
            run_graph(workspace, &data, export, cancel, &mut result, &mut on_event, None)
        } else {
            run_sequence(workspace, &data, export, cancel, &mut result, &mut on_event)
        }
    })();

    match outcome {
        Ok(()) => result.failed_index = -1,
        Err(FlowError::Canceled) => {
            let msg = FlowError::Canceled.to_string();
            result.error = Some(msg);
        }
        Err(e) => {
            let msg = e.to_string();
            if result.failed_index >= 0 {
                on_event(RunEvent::StepFailed {
                    step_index: result.failed_index as usize,
                    message: msg.clone(),
                });
            }
            result.error = Some(msg);
        }
    }
    result.elapsed_us = start.elapsed().as_micros();
    result.elapsed_ms = result.elapsed_us / 1000;
    result
}

fn run_sequence(
    workspace: &Workspace,
    project: &Project,
    export: bool,
    cancel: &CancelFlag,
    result: &mut RunResult,
    on_event: &mut dyn FnMut(RunEvent),
) -> FlowResult<()> {
    let mut data: Option<Arc<Table>> = None;
    for i in 0..project.steps.len() {
        cancel.check()?;
        result.failed_index = i as isize;
        project.validate_step(i)?;
        let step = &project.steps[i];
        let def = require_component(&step.id)?;
        let step_start = std::time::Instant::now();
        on_event(RunEvent::StepStarted { step_index: i });
        if def.is_writer() {
            check_name(&step.values[0])?;
            if export {
                let tbl = data
                    .as_ref()
                    .ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
                let exported = workspace.export(&step.values[0], export_format(step)?, tbl, cancel)?;
                result.exported_file = Some(exported.clone());
                result.exported_files.push(exported);
            }
        } else if step.id == "dbOutput" {
            let tbl = data
                .as_ref()
                .ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            let mut frame = Snapshot::from_table(tbl);
            let res = database::execute_output_with_progress(
                workspace,
                step,
                tbl,
                &mut frame,
                export,
                cancel,
                &mut |rows, total| {
                    on_event(RunEvent::StepProgress {
                        step_index: i,
                        rows,
                        total,
                    });
                },
            );
            let snap_clone = frame.clone();
            result.frames.push(Some(frame));
            let written = res?;
            if export {
                result
                    .db_writes
                    .push(format!("{} rows -> {} · {}", written, step.values[0], step.values[1]));
            }
            result.order.push(i);
            on_event(RunEvent::StepFinished {
                step_index: i,
                step_key: step.key.clone(),
                frame: snap_clone,
                rejected: None,
                elapsed_us: step_start.elapsed().as_micros(),
            });
            continue;
        } else {
            let next = execute_step_with_progress(
                workspace,
                data.as_deref(),
                step,
                None,
                None,
                export,
                cancel,
                &mut |rows, total| {
                    on_event(RunEvent::StepProgress {
                        step_index: i,
                        rows,
                        total,
                    });
                },
            )?;
            data = Some(Arc::new(next));
        }
        if let Some(ref tbl) = data {
            let frame = Snapshot::from_table(tbl);
            on_event(RunEvent::StepFinished {
                step_index: i,
                step_key: step.key.clone(),
                frame: frame.clone(),
                rejected: None,
                elapsed_us: step_start.elapsed().as_micros(),
            });
            result.frames.push(Some(frame));
            result.order.push(i);
        }
    }
    Ok(())
}

struct DatabaseStage {
    input: Option<Table>,
    output: Option<Arc<Table>>,
}

/// Run an approved, context-resolved graph against a private source snapshot.
/// The graph never opens a connection. It returns the entire table at the
/// database writer (preview frames are truncated), or writes an attempt CSV.
pub fn stage_database_project(
    workspace: &Workspace,
    project: &Project,
    input: Option<Table>,
    cancel: &CancelFlag,
) -> FlowResult<(RunResult, Option<Arc<Table>>)> {
    project.validate()?;
    if project.version != 2
        || project.context.is_some()
        || project.steps.iter().any(|s| matches!(
            s.id.as_str(), "dbConnection" | "dbRow" | "writeExcel" | "writeJson" | "writeXml"
        ))
        || project.steps.iter().any(|s| s.id == "write" && s.values[1] != "CSV")
        || project.steps.iter().filter(|s| s.id == "dbInput").count() != usize::from(input.is_some())
        || project.steps.iter().filter(|s| s.id == "dbOutput" || s.id == "write").count() != 1
    {
        return Err(FlowError::invalid("Expected one staged database graph."));
    }
    let mut stage = DatabaseStage { input, output: None };
    let mut result = RunResult {
        frames: vec![None; project.steps.len()],
        ..Default::default()
    };
    run_graph(workspace, project, true, cancel, &mut result, &mut |_| {}, Some(&mut stage))?;
    cancel.check()?;
    result.failed_index = -1;
    Ok((result, stage.output))
}

fn run_graph(
    workspace: &Workspace,
    project: &Project,
    export: bool,
    cancel: &CancelFlag,
    result: &mut RunResult,
    on_event: &mut dyn FnMut(RunEvent),
    mut stage: Option<&mut DatabaseStage>,
) -> FlowResult<()> {
    cancel.check()?;
    let graph = match ExecutionGraph::build(project, None) {
        Ok(g) => g,
        Err((e, bad)) => {
            result.failed_index = bad;
            return Err(e);
        }
    };

    let n = project.steps.len();
    let mut main_out: Vec<Option<Arc<Table>>> = vec![None; n];
    let mut rej_out: Vec<Option<Arc<Table>>> = vec![None; n];
    let mut main_rem: Vec<usize> = graph.nodes.iter().map(|nd| nd.main_consumers).collect();
    let mut rej_rem: Vec<usize> = graph.nodes.iter().map(|nd| nd.reject_consumers).collect();

    let mut writes: Vec<usize> = Vec::new();
    let mut db_outputs: Vec<usize> = Vec::new();
    let mut incomplete: isize = -1;
    let mut missing: &'static str = "";

    for &idx in &graph.order {
        cancel.check()?;
        result.failed_index = idx as isize;
        project.validate_step(idx)?;
        let node = &graph.nodes[idx];
        let step = &project.steps[idx];
        let def = require_component(&step.id)?;

        if let Some(port) = node.inputs.iter().position(|inp| inp.is_none()) {
            if incomplete < 0 {
                incomplete = idx as isize;
                missing = if port == 0 {
                    "main"
                } else if step.id == "unionRows" {
                    "second"
                } else {
                    "lookup"
                };
            }
            continue;
        }

        if node
            .inputs
            .iter()
            .any(|inp| result.frames[inp.unwrap().source_index].is_none())
        {
            continue;
        }

        if def.is_writer() {
            check_name(&step.values[0])?;
            if export {
                writes.push(idx);
                continue;
            }
        }

        if step.id == "dbOutput" {
            // Validate all target schemas before publishing any pending outputs.
            // Keep a separate report per branch, including the failed comparison.
            let step_start = std::time::Instant::now();
            on_event(RunEvent::StepStarted { step_index: idx });
            let src = node.inputs[0].unwrap();
            let source_tbl = if export {
                if src.reject {
                    rej_out[src.source_index].clone()
                } else {
                    main_out[src.source_index].clone()
                }
            } else if src.reject {
                rej_rem[src.source_index] = rej_rem[src.source_index].saturating_sub(1);
                if rej_rem[src.source_index] == 0 {
                    rej_out[src.source_index].take()
                } else {
                    rej_out[src.source_index].clone()
                }
            } else {
                main_rem[src.source_index] = main_rem[src.source_index].saturating_sub(1);
                if main_rem[src.source_index] == 0 {
                    main_out[src.source_index].take()
                } else {
                    main_out[src.source_index].clone()
                }
            };
            let source_tbl = source_tbl
                .ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            let mut frame = Snapshot::from_table(&source_tbl);
            if let Some(stage) = stage.as_deref_mut() {
                stage.output = Some(source_tbl);
                result.frames[idx] = Some(frame);
                result.order.push(idx);
                continue;
            }
            let check_res =
                database::execute_output(workspace, step, &source_tbl, &mut frame, false, cancel);
            let snap_clone = frame.clone();
            result.frames[idx] = Some(frame);
            check_res?;
            if export {
                db_outputs.push(idx);
            } else {
                result.order.push(idx);
                on_event(RunEvent::StepFinished {
                    step_index: idx,
                    step_key: step.key.clone(),
                    frame: snap_clone,
                    rejected: None,
                    elapsed_us: step_start.elapsed().as_micros(),
                });
            }
            continue;
        }

        let step_start = std::time::Instant::now();
        on_event(RunEvent::StepStarted { step_index: idx });

        let take_port = |out_ref: crate::graph::OutputRef,
                         main_out: &mut [Option<Arc<Table>>],
                         rej_out: &mut [Option<Arc<Table>>],
                         main_rem: &mut [usize],
                         rej_rem: &mut [usize]|
         -> Option<Arc<Table>> {
            if out_ref.reject {
                rej_rem[out_ref.source_index] = rej_rem[out_ref.source_index].saturating_sub(1);
                if rej_rem[out_ref.source_index] == 0 {
                    rej_out[out_ref.source_index].take()
                } else {
                    rej_out[out_ref.source_index].clone()
                }
            } else {
                main_rem[out_ref.source_index] = main_rem[out_ref.source_index].saturating_sub(1);
                if main_rem[out_ref.source_index] == 0 {
                    main_out[out_ref.source_index].take()
                } else {
                    main_out[out_ref.source_index].clone()
                }
            }
        };

        let input_tbl = if !node.inputs.is_empty() {
            take_port(
                node.inputs[0].unwrap(),
                &mut main_out,
                &mut rej_out,
                &mut main_rem,
                &mut rej_rem,
            )
        } else {
            None
        };
        let lookup_tbl = if node.inputs.len() == 2 {
            take_port(
                node.inputs[1].unwrap(),
                &mut main_out,
                &mut rej_out,
                &mut main_rem,
                &mut rej_rem,
            )
        } else {
            None
        };

        let mut rejected_tbl = if node.has_reject {
            let inp = input_tbl
                .as_ref()
                .ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            let mut rej = Table::new(inp.headers())?;
            rej.inherit_columns(inp);
            Some(rej)
        } else {
            None
        };

        // Pass-through components share the Arc<Table> with zero copy!
        let output_arc = if let ("dbInput", Some(stage)) = (step.id.as_str(), stage.as_deref_mut()) {
            Arc::new(stage.input.take().ok_or_else(|| FlowError::invalid("Missing database snapshot."))?)
        } else if matches!(
            step.id.as_str(),
            "log" | "write" | "writeExcel" | "writeJson" | "writeXml" | "duplicate"
        ) {
            input_tbl.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?
        } else {
            Arc::new(execute_step_with_progress(
                workspace,
                input_tbl.as_deref(),
                step,
                lookup_tbl.as_deref(),
                rejected_tbl.as_mut(),
                export,
                cancel,
                &mut |rows, total| {
                    on_event(RunEvent::StepProgress {
                        step_index: idx,
                        rows,
                        total,
                    });
                },
            )?)
        };

        let frame = Snapshot::from_table(&output_arc);
        let rej_snap = rejected_tbl.as_ref().map(Snapshot::from_table);
        on_event(RunEvent::StepFinished {
            step_index: idx,
            step_key: step.key.clone(),
            frame: frame.clone(),
            rejected: rej_snap.clone(),
            elapsed_us: step_start.elapsed().as_micros(),
        });
        result.frames[idx] = Some(frame);
        result.order.push(idx);
        if main_rem[idx] > 0 {
            main_out[idx] = Some(output_arc);
        }
        if let Some(rej) = rejected_tbl {
            if let Some(rs) = rej_snap {
                result.rejected.insert(step.key.clone(), rs);
            }
            if rej_rem[idx] > 0 {
                rej_out[idx] = Some(Arc::new(rej));
            }
        }
    }

    cancel.check()?;
    if incomplete >= 0 {
        result.failed_index = incomplete;
        let name = require_component(&project.steps[incomplete as usize].id)?.name;
        return Err(FlowError::invalid(format!(
            "Connect the {} input of {}.",
            missing, name
        )));
    }

    if !writes.is_empty() {
        let mut pending = Vec::with_capacity(writes.len());
        let mut frames = Vec::with_capacity(writes.len());
        let mut write_starts = Vec::with_capacity(writes.len());
        let mut write_err: Option<FlowError> = None;

        for &idx in &writes {
            result.failed_index = idx as isize;
            write_starts.push(std::time::Instant::now());
            on_event(RunEvent::StepStarted { step_index: idx });
            if let Err(e) = cancel.check() {
                write_err = Some(e);
                break;
            }
            let src = graph.nodes[idx].inputs[0].unwrap();
            let tbl = if src.reject {
                rej_rem[src.source_index] = rej_rem[src.source_index].saturating_sub(1);
                if rej_rem[src.source_index] == 0 {
                    rej_out[src.source_index].take()
                } else {
                    rej_out[src.source_index].clone()
                }
            } else {
                main_rem[src.source_index] = main_rem[src.source_index].saturating_sub(1);
                if main_rem[src.source_index] == 0 {
                    main_out[src.source_index].take()
                } else {
                    main_out[src.source_index].clone()
                }
            };
            let Some(tbl) = tbl else {
                write_err = Some(FlowError::invalid("Missing writer input."));
                break;
            };
            let snap = Snapshot::from_table(&tbl);
            let total_rows = snap.total_rows;
            frames.push(snap);
            let step = &project.steps[idx];
            match export_format(step)
                .and_then(|fmt| PendingExport::create(workspace, &step.values[0], fmt, &tbl, cancel))
            {
                Ok(p) => {
                    on_event(RunEvent::StepProgress {
                        step_index: idx,
                        rows: total_rows,
                        total: Some(total_rows),
                    });
                    pending.push(p);
                }
                Err(e) => {
                    write_err = Some(e);
                    break;
                }
            }
        }

        if write_err.is_none() {
            for (j, p) in pending.iter_mut().enumerate() {
                let idx = writes[j];
                result.failed_index = idx as isize;
                match p.publish(cancel) {
                    Ok(fname) => {
                        result.exported_files.push(fname);
                        on_event(RunEvent::StepFinished {
                            step_index: idx,
                            step_key: project.steps[idx].key.clone(),
                            frame: frames[j].clone(),
                            rejected: None,
                            elapsed_us: write_starts[j].elapsed().as_micros(),
                        });
                    }
                    Err(e) => {
                        write_err = Some(e);
                        break;
                    }
                }
            }
        }

        if let Some(err) = write_err {
            for p in &pending {
                let _ = p.discard();
            }
            result.exported_files.clear();
            return Err(err);
        }

        for (j, &idx) in writes.iter().enumerate() {
            result.frames[idx] = Some(frames[j].clone());
            result.order.push(idx);
        }
        result.exported_file = result.exported_files.first().cloned();
    }

    if !db_outputs.is_empty() {
        for &idx in &db_outputs {
            result.failed_index = idx as isize;
            let step_start = std::time::Instant::now();
            on_event(RunEvent::StepStarted { step_index: idx });
            cancel.check()?;
            let src = graph.nodes[idx].inputs[0].unwrap();
            let tbl = if src.reject {
                rej_rem[src.source_index] = rej_rem[src.source_index].saturating_sub(1);
                if rej_rem[src.source_index] == 0 {
                    rej_out[src.source_index].take()
                } else {
                    rej_out[src.source_index].clone()
                }
            } else {
                main_rem[src.source_index] = main_rem[src.source_index].saturating_sub(1);
                if main_rem[src.source_index] == 0 {
                    main_out[src.source_index].take()
                } else {
                    main_out[src.source_index].clone()
                }
            }
            .ok_or_else(|| FlowError::invalid("Missing database output input."))?;
            let step = &project.steps[idx];
            let mut frame = result.frames[idx]
                .take()
                .unwrap_or_else(|| Snapshot::from_table(&tbl));
            let res = database::execute_output_with_progress(
                workspace,
                step,
                &tbl,
                &mut frame,
                true,
                cancel,
                &mut |rows, total| {
                    on_event(RunEvent::StepProgress {
                        step_index: idx,
                        rows,
                        total,
                    });
                },
            );
            let snap_clone = frame.clone();
            result.frames[idx] = Some(frame);
            let written = res?;
            result.db_writes.push(format!(
                "{} rows -> {} · {}",
                written, step.values[0], step.values[1]
            ));
            result.order.push(idx);
            on_event(RunEvent::StepFinished {
                step_index: idx,
                step_key: step.key.clone(),
                frame: snap_clone,
                rejected: None,
                elapsed_us: step_start.elapsed().as_micros(),
            });
        }
    }
    Ok(())
}

fn export_format(step: &Step) -> FlowResult<&str> {
    match step.id.as_str() {
        "write" => Ok(step.values[1].as_str()),
        "writeExcel" => Ok("XLSX"),
        "writeJson" => Ok(step.values[1].as_str()),
        "writeXml" => Ok("XML"),
        _ => Err(FlowError::invalid("Unsupported export component.")),
    }
}

pub fn number(s: &str) -> FlowResult<Decimal> {
    parse_strict_decimal(s).ok_or_else(|| {
        FlowError::invalid(
            "Expected a number with a decimal point. Check blank or non-numeric cells.",
        )
    })
}

pub fn execute_step(
    workspace: &Workspace,
    data: Option<&Table>,
    step: &Step,
    lookup: Option<&Table>,
    rejected: Option<&mut Table>,
    cancel: &CancelFlag,
) -> FlowResult<Table> {
    execute_step_ex(workspace, data, step, lookup, rejected, false, cancel)
}

pub fn execute_step_ex(
    workspace: &Workspace,
    data: Option<&Table>,
    step: &Step,
    lookup: Option<&Table>,
    rejected: Option<&mut Table>,
    commit: bool,
    cancel: &CancelFlag,
) -> FlowResult<Table> {
    execute_step_with_progress(
        workspace,
        data,
        step,
        lookup,
        rejected,
        commit,
        cancel,
        &mut |_, _| {},
    )
}

fn execute_step_with_progress(
    workspace: &Workspace,
    data: Option<&Table>,
    step: &Step,
    lookup: Option<&Table>,
    rejected: Option<&mut Table>,
    commit: bool,
    cancel: &CancelFlag,
    on_progress: &mut dyn FnMut(usize, Option<usize>),
) -> FlowResult<Table> {
    let v = &step.values;
    match step.id.as_str() {
        "sample" => delimited::parse(SAMPLE_CSV, b',', cancel),
        "read" => read_delimited(workspace, &v[0], cancel),
        "readExcel" => {
            let bytes = workspace.read_input_bytes(&v[0], &[".xlsx"])?;
            workbook::read_xlsx(&bytes, &v[1], cancel)
        }
        "readJson" => {
            let bytes = workspace.read_input_bytes(&v[0], &[".json", ".jsonl"])?;
            records::read(&bytes, &v[1], &v[2], cancel)
        }
        "readXml" => {
            let bytes = workspace.read_input_bytes(&v[0], &[".xml"])?;
            records::read(&bytes, "XML", &v[1], cancel)
        }
        "dbConnection" => database::execute_connection(workspace, &v[0], &v[1], cancel),
        "dbInput" => {
            database::execute_input_with_progress(workspace, &v[0], &v[1], &v[2], cancel, on_progress)
        }
        "dbRow" => {
            let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            database::execute_row_with_progress(
                workspace,
                &v[0],
                &v[1],
                &v[2],
                d,
                commit,
                cancel,
                on_progress,
            )
        }
        "paste" => {
            let sep = match v[0].as_str() {
                "Tab" => b'\t',
                "Comma" => b',',
                _ => b';',
            };
            delimited::parse(&v[1], sep, cancel)
        }
        "log" | "write" | "writeExcel" | "writeJson" | "writeXml" | "duplicate" => {
            Ok(data
                .ok_or_else(|| FlowError::invalid("Connect an input to this step."))?
                .clone())
        }
        "filter" => {
            let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            exec_filter(d, v, rejected, cancel)
        }
        "select" => {
            let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            exec_select(d, &v[0], cancel)
        }
        "rename" => {
            let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            let idx = d.index_of(&v[0])?;
            let mut hdrs = d.headers().to_vec();
            hdrs[idx] = v[1].clone();
            let mut out = Table::with_capacity(&hdrs, d.row_count(), d.arena_bytes())?;
            out.inherit_columns(d);
            for r in 0..d.row_count() {
                if (r & 255) == 0 {
                    cancel.check()?;
                }
                out.push_row_from(d, r)?;
            }
            Ok(out)
        }
        "clean" => {
            let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            let idx = d.index_of(&v[0])?;
            let mode = v[1].as_str();
            let mut out = Table::with_capacity(d.headers(), d.row_count(), d.arena_bytes())?;
            out.inherit_columns(d);
            out.set_column_spec(idx, None);
            for r in 0..d.row_count() {
                if (r & 255) == 0 {
                    cancel.check()?;
                }
                let raw = d.cell(r, idx);
                match mode {
                    "Uppercase" => {
                        let up = raw.to_uppercase();
                        out.push_row_from_replace(d, r, idx, &up)?;
                    }
                    "Lowercase" => {
                        let lo = raw.to_lowercase();
                        out.push_row_from_replace(d, r, idx, &lo)?;
                    }
                    _ => {
                        out.push_row_from_replace(d, r, idx, raw.trim())?;
                    }
                }
            }
            Ok(out)
        }
        "replace" => {
            let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            if v[1].is_empty() {
                return Err(FlowError::invalid("Enter text to find."));
            }
            let idx = d.index_of(&v[0])?;
            let search = v[1].as_str();
            let repl = v[2].as_str();
            let mut out = Table::with_capacity(d.headers(), d.row_count(), d.arena_bytes())?;
            out.inherit_columns(d);
            out.set_column_spec(idx, None);
            for r in 0..d.row_count() {
                if (r & 255) == 0 {
                    cancel.check()?;
                }
                let raw = d.cell(r, idx);
                if raw.contains(search) {
                    let replaced = bounded_replace(raw, search, repl)
                        .map_err(|e| FlowError::invalid(format!("Row {} · {}", r + 1, e)))?;
                    out.push_row_from_replace(d, r, idx, &replaced)?;
                } else {
                    out.push_row_from(d, r)?;
                }
            }
            Ok(out)
        }
        "fill" => {
            let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            let idx = d.index_of(&v[0])?;
            let fill_val = v[1].as_str();
            let mut out = Table::with_capacity(d.headers(), d.row_count(), d.arena_bytes())?;
            out.inherit_columns(d);
            out.set_column_spec(idx, None);
            for r in 0..d.row_count() {
                if (r & 255) == 0 {
                    cancel.check()?;
                }
                if d.cell(r, idx).trim().is_empty() {
                    out.push_row_from_replace(d, r, idx, fill_val)?;
                } else {
                    out.push_row_from(d, r)?;
                }
            }
            Ok(out)
        }
        "unique" => {
            let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            exec_unique(d, &v[0], rejected, cancel)
        }
        "sort" => {
            let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            exec_sort(d, v, cancel)
        }
        "limit" => {
            let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            let limit: usize = v[0].trim().parse().map_err(|_| {
                FlowError::invalid("Enter a whole row count of zero or more.")
            })?;
            let take = limit.min(d.row_count());
            let mut out = Table::with_capacity(d.headers(), take, take * d.col_count() * 8)?;
            out.inherit_columns(d);
            for r in 0..take {
                if (r & 255) == 0 {
                    cancel.check()?;
                }
                out.push_row_from(d, r)?;
            }
            Ok(out)
        }
        "add" => {
            let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            let mut hdrs = d.headers().to_vec();
            hdrs.push(v[0].clone());
            let mut out = Table::with_capacity(&hdrs, d.row_count(), d.arena_bytes() + d.row_count() * 8)?;
            out.inherit_columns(d);
            let is_rownum = v[1] == "Row number";
            let constant = v[2].as_str();
            let mut num_buf = String::with_capacity(16);
            for r in 0..d.row_count() {
                if (r & 255) == 0 {
                    cancel.check()?;
                }
                if is_rownum {
                    use std::fmt::Write;
                    num_buf.clear();
                    let _ = write!(num_buf, "{}", r + 1);
                    out.push_row_from_plus(d, r, &num_buf)?;
                } else {
                    out.push_row_from_plus(d, r, constant)?;
                }
            }
            Ok(out)
        }
        "split" => {
            let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            if v[1].is_empty() {
                return Err(FlowError::invalid("Enter a separator."));
            }
            let idx = d.index_of(&v[0])?;
            let sep = v[1].as_str();
            let mut hdrs = d.headers().to_vec();
            hdrs.push(v[2].clone());
            let mut out = Table::with_capacity(&hdrs, d.row_count(), d.arena_bytes())?;
            out.inherit_columns(d);
            out.set_column_spec(idx, None);
            let cols = d.col_count();
            for r in 0..d.row_count() {
                if (r & 255) == 0 {
                    cancel.check()?;
                }
                let cell = d.cell(r, idx);
                let (left, right) = match cell.split_once(sep) {
                    Some((l, ri)) => (l, ri),
                    None => (cell, ""),
                };
                let mut g = out.start_row()?;
                for c in 0..cols {
                    out.push_stream_cell(&mut g, if c == idx { left } else { d.cell(r, c) })?;
                }
                out.push_stream_cell(&mut g, right)?;
                out.finish_row(g)?;
            }
            Ok(out)
        }
        "merge" => {
            let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            let first = d.index_of(&v[0])?;
            let second = d.index_of(&v[1])?;
            let sep = v[2].as_str();
            let mut hdrs = d.headers().to_vec();
            hdrs.push(v[3].clone());
            let mut out = Table::with_capacity(&hdrs, d.row_count(), d.arena_bytes() + d.row_count() * 16)?;
            out.inherit_columns(d);
            let mut buf = String::new();
            for r in 0..d.row_count() {
                if (r & 255) == 0 {
                    cancel.check()?;
                }
                buf.clear();
                buf.push_str(d.cell(r, first));
                buf.push_str(sep);
                buf.push_str(d.cell(r, second));
                out.push_row_from_plus(d, r, &buf)?;
            }
            Ok(out)
        }
        "math" => {
            let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            let left = d.index_of(&v[0])?;
            let op = v[1].as_str();
            let right = d.index_of(&v[2])?;
            let mut hdrs = d.headers().to_vec();
            hdrs.push(v[3].clone());
            let mut out = Table::with_capacity(&hdrs, d.row_count(), d.arena_bytes() + d.row_count() * 12)?;
            out.inherit_columns(d);
            for r in 0..d.row_count() {
                if (r & 255) == 0 {
                    cancel.check()?;
                }
                let a = number(d.cell(r, left))
                    .map_err(|e| FlowError::invalid(format!("Row {} · {}", r + 1, e)))?;
                let b = number(d.cell(r, right))
                    .map_err(|e| FlowError::invalid(format!("Row {} · {}", r + 1, e)))?;
                let res = match op {
                    "Add" => a.checked_add(b).ok_or(FlowError::Overflow)?,
                    "Subtract" => a.checked_sub(b).ok_or(FlowError::Overflow)?,
                    "Multiply" => a.checked_mul(b).ok_or(FlowError::Overflow)?,
                    "Divide" => {
                        if b.is_zero() {
                            return Err(FlowError::invalid(format!(
                                "Row {} · Cannot divide by zero.",
                                r + 1
                            )));
                        }
                        a.checked_div(b).ok_or(FlowError::Overflow)?
                    }
                    _ => return Err(FlowError::invalid("Unknown calculation.")),
                };
                out.push_row_from_plus(d, r, &format_decimal(res))?;
            }
            Ok(out)
        }
        "append" | "unionRows" => {
            let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            let owned_extra;
            let extra_tbl = if step.id == "append" {
                owned_extra = read_delimited(workspace, &v[0], cancel)?;
                &owned_extra
            } else {
                lookup.ok_or_else(|| {
                    FlowError::invalid("Connect the second input to append its rows.")
                })?
            };
            if d.headers() != extra_tbl.headers() {
                return Err(FlowError::invalid(
                    "The two inputs need identical headers in the same order.",
                ));
            }
            let mut out = Table::with_capacity(
                d.headers(),
                d.row_count() + extra_tbl.row_count(),
                d.arena_bytes() + extra_tbl.arena_bytes(),
            )?;
            for i in 0..d.col_count() {
                out.set_column_spec(i, DbColumnSpec::union(d.column_spec(i), extra_tbl.column_spec(i)));
            }
            for r in 0..d.row_count() {
                if (r & 255) == 0 {
                    cancel.check()?;
                }
                out.push_row_from(d, r)?;
            }
            for r in 0..extra_tbl.row_count() {
                if (r & 255) == 0 {
                    cancel.check()?;
                }
                out.push_row_from(extra_tbl, r)?;
            }
            Ok(out)
        }
        "join" => {
            let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            let lkp = read_delimited(workspace, &v[0], cancel)?;
            exec_join(d, &lkp, &v[1], &v[2], &v[3], &v[4], true, cancel)
        }
        "joinRows" => {
            let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            let lkp = lookup.ok_or_else(|| {
                FlowError::invalid("Connect a lookup input to join rows.")
            })?;
            exec_join(d, lkp, &v[0], &v[1], &v[2], &v[3], false, cancel)
        }
        "group" => {
            let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
            exec_group(d, v, cancel)
        }
        _ => extra::execute_extra(data, step, rejected, cancel),
    }
}

fn read_delimited(workspace: &Workspace, file: &str, cancel: &CancelFlag) -> FlowResult<Table> {
    let text = workspace.read_input_text(file)?;
    let sep = if file.to_ascii_lowercase().ends_with(".tsv") {
        b'\t'
    } else {
        b','
    };
    delimited::parse(&text, sep, cancel)
}

fn bounded_replace(text: &str, search: &str, repl: &str) -> FlowResult<String> {
    let repl_u16 = repl.encode_utf16().count();
    let search_u16 = search.encode_utf16().count();
    if repl_u16 > search_u16 {
        let mut len = text.encode_utf16().count();
        let diff = repl_u16 - search_u16;
        for _ in text.match_indices(search) {
            len = len.saturating_add(diff);
            if len > MAX_CELL {
                return Err(FlowError::invalid(
                    "The replacement creates a field longer than 262,144 characters.",
                ));
            }
        }
    }
    Ok(text.replace(search, repl))
}

fn eq_ignore_case(a: &str, b: &str) -> bool {
    if a.is_ascii() && b.is_ascii() {
        a.eq_ignore_ascii_case(b)
    } else {
        a.to_lowercase() == b.to_lowercase()
    }
}

fn exec_filter(
    data: &Table,
    v: &[String],
    mut rejected: Option<&mut Table>,
    cancel: &CancelFlag,
) -> FlowResult<Table> {
    let idx = data.index_of(&v[0])?;
    let cond = v[1].as_str();
    let cmp = v[2].as_str();
    let cmp_lower = cmp.to_lowercase();
    let num_cmp = if matches!(cond, "Greater than" | "At least" | "Less than" | "At most") {
        parse_strict_decimal(cmp)
    } else {
        None
    };

    let mut out = Table::with_capacity(data.headers(), data.row_count() / 2, data.arena_bytes() / 2)?;
    out.inherit_columns(data);
    for r in 0..data.row_count() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        let val = data.cell(r, idx);
        let pass = match cond {
            "Equals" => eq_ignore_case(val, cmp),
            "Does not equal" => !eq_ignore_case(val, cmp),
            "Contains" => {
                if val.is_ascii() && cmp.is_ascii() {
                    val.to_ascii_lowercase().contains(&cmp_lower)
                } else {
                    val.to_lowercase().contains(&cmp_lower)
                }
            }
            "Starts with" => {
                if val.is_ascii() && cmp.is_ascii() {
                    val.len() >= cmp.len() && val[..cmp.len()].eq_ignore_ascii_case(cmp)
                } else {
                    val.to_lowercase().starts_with(&cmp_lower)
                }
            }
            "Is blank" => val.trim().is_empty(),
            "Is not blank" => !val.trim().is_empty(),
            "Greater than" | "At least" | "Less than" | "At most" => {
                let a = number(val)
                    .map_err(|e| FlowError::invalid(format!("Row {} · {}", r + 1, e)))?;
                let b = match num_cmp {
                    Some(n) => n,
                    None => number(cmp)
                        .map_err(|e| FlowError::invalid(format!("Row {} · {}", r + 1, e)))?,
                };
                match cond {
                    "Greater than" => a > b,
                    "At least" => a >= b,
                    "Less than" => a < b,
                    _ => a <= b,
                }
            }
            _ => return Err(FlowError::invalid("Unknown filter condition.")),
        };
        if pass {
            out.push_row_from(data, r)?;
        } else if let Some(ref mut rej) = rejected {
            rej.push_row_from(data, r)?;
        }
    }
    Ok(out)
}

fn exec_select(data: &Table, spec: &str, cancel: &CancelFlag) -> FlowResult<Table> {
    if spec.contains('\n') || spec.contains('\r') {
        return Err(FlowError::invalid("Enter a single list of columns."));
    }
    let parsed = delimited::parse(spec, b',', cancel)?;
    let mut keep = Vec::with_capacity(parsed.col_count());
    let mut hdrs = Vec::with_capacity(parsed.col_count());
    for h in parsed.headers() {
        let idx = data.index_of(h)?;
        keep.push(idx);
        hdrs.push(data.headers()[idx].clone());
    }
    let mut out = Table::with_capacity(&hdrs, data.row_count(), data.arena_bytes())?;
    for (j, &src_c) in keep.iter().enumerate() {
        out.set_column_spec(j, data.column_spec(src_c).cloned());
    }
    for r in 0..data.row_count() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        let mut g = out.start_row()?;
        for &c in &keep {
            out.push_stream_cell(&mut g, data.cell(r, c))?;
        }
        out.finish_row(g)?;
    }
    Ok(out)
}

struct RowRef<'a> {
    table: &'a Table,
    row: usize,
}

impl<'a> PartialEq for RowRef<'a> {
    fn eq(&self, other: &Self) -> bool {
        let cols = self.table.col_count();
        for c in 0..cols {
            if self.table.cell(self.row, c) != other.table.cell(other.row, c) {
                return false;
            }
        }
        true
    }
}
impl<'a> Eq for RowRef<'a> {}

impl<'a> Hash for RowRef<'a> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let cols = self.table.col_count();
        for c in 0..cols {
            self.table.cell(self.row, c).hash(state);
            0u8.hash(state);
        }
    }
}

fn exec_unique(
    data: &Table,
    key_col: &str,
    mut rejected: Option<&mut Table>,
    cancel: &CancelFlag,
) -> FlowResult<Table> {
    let mut out = Table::with_capacity(data.headers(), data.row_count(), data.arena_bytes())?;
    out.inherit_columns(data);
    if key_col.is_empty() {
        let mut seen: AHashSet<RowRef<'_>> = AHashSet::with_capacity(data.row_count());
        for r in 0..data.row_count() {
            if (r & 255) == 0 {
                cancel.check()?;
            }
            if seen.insert(RowRef { table: data, row: r }) {
                out.push_row_from(data, r)?;
            } else if let Some(ref mut rej) = rejected {
                rej.push_row_from(data, r)?;
            }
        }
    } else {
        let idx = data.index_of(key_col)?;
        let mut seen: AHashSet<&str> = AHashSet::with_capacity(data.row_count());
        for r in 0..data.row_count() {
            if (r & 255) == 0 {
                cancel.check()?;
            }
            if seen.insert(data.cell(r, idx)) {
                out.push_row_from(data, r)?;
            } else if let Some(ref mut rej) = rejected {
                rej.push_row_from(data, r)?;
            }
        }
    }
    Ok(out)
}

fn exec_sort(data: &Table, v: &[String], cancel: &CancelFlag) -> FlowResult<Table> {
    let idx = data.index_of(&v[0])?;
    let desc = v[2] == "Descending";
    let n = data.row_count();
    let mut out = Table::with_capacity(data.headers(), n, data.arena_bytes())?;
    out.inherit_columns(data);
    if n == 0 {
        return Ok(out);
    }

    let mut order: Vec<usize> = (0..n).collect();
    if v[1] == "Number" {
        let mut keys = Vec::with_capacity(n);
        for r in 0..n {
            if (r & 255) == 0 {
                cancel.check()?;
            }
            keys.push(number(data.cell(r, idx))?);
        }
        order.sort_by(|&a, &b| {
            let cmp = keys[a].cmp(&keys[b]);
            if desc { cmp.reverse() } else { cmp }
        });
    } else {
        order.sort_by(|&a, &b| {
            let sa = data.cell(a, idx);
            let sb = data.cell(b, idx);
            let cmp = cmp_ignore_case(sa, sb);
            if desc { cmp.reverse() } else { cmp }
        });
    }

    for (i, r) in order.into_iter().enumerate() {
        if (i & 255) == 0 {
            cancel.check()?;
        }
        out.push_row_from(data, r)?;
    }
    Ok(out)
}

#[inline]
fn cmp_ignore_case(a: &str, b: &str) -> std::cmp::Ordering {
    if a.is_ascii() && b.is_ascii() {
        for (&ba, &bb) in a.as_bytes().iter().zip(b.as_bytes().iter()) {
            let ord = ba.to_ascii_lowercase().cmp(&bb.to_ascii_lowercase());
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        a.len().cmp(&b.len())
    } else {
        a.to_lowercase().cmp(&b.to_lowercase())
    }
}

#[allow(clippy::too_many_arguments)]
fn exec_join(
    data: &Table,
    lookup: &Table,
    key: &str,
    lookup_key: &str,
    join_type: &str,
    prefix: &str,
    unique: bool,
    cancel: &CancelFlag,
) -> FlowResult<Table> {
    let from = data.index_of(key)?;
    let to = lookup.index_of(lookup_key)?;
    let lkp_cols: Vec<usize> = (0..lookup.col_count()).filter(|&c| c != to).collect();

    let mut hdrs = data.headers().to_vec();
    for &c in &lkp_cols {
        hdrs.push(format!("{}{}", prefix, lookup.headers()[c]));
    }
    let mut out = Table::with_capacity(&hdrs, data.row_count(), data.arena_bytes())?;
    out.inherit_columns(data);
    for (i, &lc) in lkp_cols.iter().enumerate() {
        out.set_column_spec(data.col_count() + i, lookup.column_spec(lc).cloned());
    }

    let mut first: AHashMap<&str, usize> = AHashMap::with_capacity(lookup.row_count());
    let mut multi: Option<AHashMap<&str, Vec<usize>>> = None;

    for r in 0..lookup.row_count() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        let k = lookup.cell(r, to);
        if let Some(&prev) = first.get(k) {
            if unique {
                return Err(FlowError::invalid(
                    "Choose a unique key in the lookup file. This key has duplicates.",
                ));
            }
            let map = multi.get_or_insert_with(AHashMap::new);
            map.entry(k).or_insert_with(|| vec![prev]).push(r);
        } else {
            first.insert(k, r);
        }
    }

    let is_left = join_type == "Left";
    let left_cols = data.col_count();
    for r in 0..data.row_count() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        let k = data.cell(r, from);
        let Some(&first_match) = first.get(k) else {
            if is_left {
                let mut g = out.start_row()?;
                for c in 0..left_cols {
                    out.push_stream_cell(&mut g, data.cell(r, c))?;
                }
                for _ in 0..lkp_cols.len() {
                    out.push_stream_cell(&mut g, "")?;
                }
                out.finish_row(g)?;
            }
            continue;
        };

        if let Some(matches) = multi.as_ref().and_then(|m| m.get(k)) {
            for &mr in matches {
                let mut g = out.start_row()?;
                for c in 0..left_cols {
                    out.push_stream_cell(&mut g, data.cell(r, c))?;
                }
                for &lc in &lkp_cols {
                    out.push_stream_cell(&mut g, lookup.cell(mr, lc))?;
                }
                out.finish_row(g)?;
            }
        } else {
            let mut g = out.start_row()?;
            for c in 0..left_cols {
                out.push_stream_cell(&mut g, data.cell(r, c))?;
            }
            for &lc in &lkp_cols {
                out.push_stream_cell(&mut g, lookup.cell(first_match, lc))?;
            }
            out.finish_row(g)?;
        }
    }
    Ok(out)
}

struct GroupAcc<'a> {
    key: &'a str,
    val: Decimal,
    count: i64,
}

fn exec_group(data: &Table, v: &[String], cancel: &CancelFlag) -> FlowResult<Table> {
    let mode = v[1].as_str();
    let key_col = data.index_of(&v[0])?;
    let val_col = if mode == "Count" {
        None
    } else {
        Some(data.index_of(&v[2])?)
    };

    let mut out = Table::new(&[data.headers()[key_col].as_str(), v[3].as_str()])?;
    out.set_column_spec(0, data.column_spec(key_col).cloned());
    if data.row_count() == 0 {
        return Ok(out);
    }

    let mut idx_by_key: AHashMap<&str, usize> = AHashMap::new();
    let mut groups: Vec<GroupAcc<'_>> = Vec::new();

    for r in 0..data.row_count() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        let k = data.cell(r, key_col);
        let n = match val_col {
            Some(vc) => number(data.cell(r, vc))?,
            None => Decimal::ZERO,
        };
        if let Some(&gi) = idx_by_key.get(k) {
            let g = &mut groups[gi];
            g.count += 1;
            match mode {
                "Sum" | "Average" => g.val = g.val.checked_add(n).ok_or(FlowError::Overflow)?,
                "Minimum" => {
                    if n < g.val {
                        g.val = n;
                    }
                }
                "Maximum" => {
                    if n > g.val {
                        g.val = n;
                    }
                }
                _ => {}
            }
        } else {
            let gi = groups.len();
            idx_by_key.insert(k, gi);
            groups.push(GroupAcc {
                key: k,
                val: n,
                count: 1,
            });
        }
    }

    out.reserve(groups.len(), groups.len() * 24);
    for (i, g) in groups.iter().enumerate() {
        if (i & 255) == 0 {
            cancel.check()?;
        }
        let measure = match mode {
            "Count" => Decimal::from(g.count),
            "Average" => g
                .val
                .checked_div(Decimal::from(g.count))
                .ok_or(FlowError::Overflow)?,
            _ => g.val,
        };
        out.push_row(&[g.key, &format_decimal(measure)])?;
    }
    Ok(out)
}
