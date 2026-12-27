//! Both the supervisor and the isolated runner apply this policy to their own
//! copy of the project bytes. Keep errors free of project text and filenames.
use pipecraft_core::{
    context,
    database::validate_table_name,
    graph::ExecutionGraph,
    project::{Project, UPSERT_BY_KEY},
    table::MAX_ROWS,
    workspace::{check_input_name, check_name, MAX_PROJECT_BYTES},
};
use serde_json::Value;
use std::collections::HashSet;

const INVALID: &str = "Invalid or unsupported project.";
const BAD_CONTEXT: &str = "Invalid or unresolved project context.";
const BAD_FILE: &str = "Expected a local CSV filename.";
const MAX_INPUTS: usize = 8;

pub const RUNTIME_CSV: &str = "csv-v1";
pub const RUNTIME_DB: &str = "db-v1";

#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    pub runtime: String,
    pub inputs: Vec<String>,
    pub db_bindings: Vec<String>,
    pub output: String,
}

// The desktop reader tolerates extra settings. Scheduled projects have an
// explicit wire format. Project::deserialize separately checks duplicate
// fields, types, versions, step sizes and links.
fn check_fields(bytes: &[u8]) -> Result<(), String> {
    fn only(object: &Value, fields: &[&str]) -> Result<(), String> {
        let mut keys = object.as_object().ok_or(INVALID)?.keys();
        if keys.all(|k| fields.contains(&k.as_str())) {
            Ok(())
        } else {
            Err(INVALID.into())
        }
    }
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let project: Value = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    only(&project, &["version", "name", "steps", "links", "context"])?;
    for step in project["steps"].as_array().ok_or(INVALID)? {
        only(step, &["component", "values", "key", "x", "y", "label"])?;
    }
    if let Some(links) = project.get("links") {
        for link in links.as_array().ok_or(INVALID)? {
            only(link, &["from", "to", "port", "reject", "name"])?;
        }
    }
    Ok(())
}

fn check_context(text: &str) -> Result<(), String> {
    let mut keys = HashSet::new();
    for line in text.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=').ok_or(BAD_CONTEXT)?;
        if key.is_empty()
            || key.len() > 64
            || key.as_bytes()[0].is_ascii_digit()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || !keys.insert(key)
            || keys.len() > 128
            || credential_key(key)
            || value != value.trim()
            || value.contains("${")
        {
            return Err(BAD_CONTEXT.into());
        }
    }
    Ok(())
}

// Reject common credential settings. Other text fields and arbitrary literals
// still require review before release signing.
fn credential_key(key: &str) -> bool {
    let normalized = key.replace('_', "").to_ascii_lowercase();
    [
        "password",
        "passwd",
        "pwd",
        "token",
        "secret",
        "apikey",
        "privatekey",
        "connectionstring",
    ]
    .iter()
    .any(|suffix| normalized.ends_with(suffix))
}

// Reject disconnected branches, dangling transforms and unbound input ports
// before snapshotting. These are legitimate Studio drafts, but cannot run.
fn check_connections(project: &Project, terminals: &[usize]) -> Result<(), String> {
    let graph = ExecutionGraph::build(project, None).map_err(|_| INVALID)?;
    let mut neighbors = vec![Vec::new(); graph.nodes.len()];
    for node in &graph.nodes {
        if !terminals.contains(&node.index)
            && project.steps[node.index].id != "log"
            && node.main_consumers + node.reject_consumers == 0
        {
            return Err(INVALID.into());
        }
        for input in &node.inputs {
            let src = input.ok_or(INVALID)?.source_index;
            neighbors[node.index].push(src);
            neighbors[src].push(node.index);
        }
    }
    let mut seen = HashSet::new();
    let mut pending: Vec<usize> = terminals.to_vec();
    while let Some(i) = pending.pop() {
        if seen.insert(i) {
            pending.extend(&neighbors[i]);
        }
    }
    if seen.len() != graph.nodes.len() {
        return Err(INVALID.into());
    }
    Ok(())
}

fn push_unique_binding(bindings: &mut Vec<String>, name: &str) -> Result<(), String> {
    if name.trim() != name || name.len() > 80 || check_name(name).is_err() {
        return Err(INVALID.into());
    }
    if bindings.iter().any(|b| b.to_uppercase() == name.to_uppercase()) {
        return Err("Use separate database reader and publisher bindings.".into());
    }
    bindings.push(name.to_string());
    Ok(())
}

// This prevents SQL batches. The database enforces the read-only transaction.
pub fn source_slice(values: &[String]) -> Result<(&str, usize), String> {
    let [_, query, bound] = values else {
        return Err(INVALID.into());
    };
    let sql = query.trim();
    let sql = sql.strip_suffix(';').unwrap_or(sql).trim_end();
    let limit: usize = bound.trim().parse().map_err(|_| INVALID)?;
    if !sql.split_whitespace().next().is_some_and(|s| s.eq_ignore_ascii_case("SELECT"))
        || sql.contains(';') || sql.contains("--") || sql.contains("/*")
        || limit > MAX_ROWS
    {
        return Err("Use one SELECT and an explicit row limit.".into());
    }
    Ok((sql, if limit == 0 { MAX_ROWS } else { limit }))
}

pub fn check_target(table: &str) -> Result<(), String> {
    validate_table_name(table).map_err(|_| INVALID)?;
    let schema = table.split_once('.').map_or("public", |(name, _)| name);
    if table != table.trim()
        || table.split('.').any(|part| part.len() > 63)
        || schema.starts_with("pg_")
        || matches!(schema, "pipecraft" | "information_schema")
    {
        return Err(INVALID.into());
    }
    Ok(())
}

pub fn parse_keys(raw: &str) -> Result<Vec<String>, String> {
    const ERR: &str = "Provide 1 to 8 distinct exact PostgreSQL key column names.";
    if raw.is_empty() || raw != raw.trim() {
        return Err(ERR.into());
    }
    let mut keys = Vec::new();
    for segment in raw.split(',') {
        let name = segment.trim();
        if name.is_empty()
            || name.len() > 63
            || name.contains('.')
            || validate_table_name(name).is_err()
            || keys.iter().any(|existing: &String| existing == name)
        {
            return Err(ERR.into());
        }
        keys.push(name.to_string());
    }
    if keys.is_empty() || keys.len() > 8 {
        return Err(ERR.into());
    }
    Ok(keys)
}

pub fn check_key(key: &str) -> Result<(), String> {
    parse_keys(key).map(|_| ())
}

fn csv_name(file: &str) -> Result<(), String> {
    check_input_name(file, &[".csv"]).map_err(|_| BAD_FILE)?;
    // No hidden names or Windows short-name aliases in portable bindings.
    if file.starts_with('.') || file.contains('~') {
        return Err(BAD_FILE.into());
    }
    Ok(())
}

pub fn validate(project_bytes: &[u8]) -> Result<Plan, String> {
    prepare(project_bytes).map(|(plan, _)| plan)
}

pub fn validate_bundled(project_bytes: &[u8]) -> Result<Plan, String> {
    prepare_with_mode(project_bytes, false).map(|(plan, _)| plan)
}

pub(crate) fn prepare(project_bytes: &[u8]) -> Result<(Plan, Project), String> {
    prepare_with_mode(project_bytes, true)
}

pub(crate) fn prepare_with_mode(project_bytes: &[u8], strict_db: bool) -> Result<(Plan, Project), String> {
    if project_bytes.len() > MAX_PROJECT_BYTES {
        return Err(INVALID.into());
    }
    let mut project = Project::deserialize(project_bytes).map_err(|_| INVALID)?;
    check_fields(project_bytes)?;
    check_context(project.context.as_deref().unwrap_or(""))?;
    context::resolve_project(&mut project).map_err(|_| BAD_CONTEXT)?;
    project.context = None;
    project.validate().map_err(|_| INVALID)?;
    // The graph executor emits reject counts for legacy sequences too.
    project.ensure_graph().map_err(|_| INVALID)?;

    let mut inputs = Vec::<String>::new();
    let mut db_bindings = Vec::<String>::new();
    let mut db_input = false;
    let mut csv_writer = None;
    let mut db_outputs = Vec::<(usize, String)>::new();
    for (index, step) in project.steps.iter().enumerate() {
        if step.values.iter().any(|value| value.contains("${")) {
            return Err(BAD_CONTEXT.into());
        }
        match step.id.as_str() {
            "read" | "append" | "join" => {
                let file = &step.values[0];
                csv_name(file)?;
                if !inputs.contains(file) {
                    let folded = file.to_uppercase();
                    if inputs.len() >= MAX_INPUTS
                        || inputs.iter().any(|s| s.to_uppercase() == folded)
                    {
                        return Err("Too many inputs or ambiguous CSV filenames.".into());
                    }
                    inputs.push(file.clone());
                }
            }
            "dbInput" if !db_input => {
                db_input = true;
                push_unique_binding(&mut db_bindings, &step.values[0])?;
                source_slice(&step.values)?;
            }
            "dbOutput" => {
                let conn = &step.values[0];
                let table = &step.values[1];
                push_unique_binding(&mut db_bindings, conn)?;
                check_target(table)?;
                if step.values[2] == UPSERT_BY_KEY {
                    if !strict_db {
                        return Err("Upsert by key requires private worker bindings.".into());
                    }
                    check_key(&step.values[5])?;
                }
                if strict_db
                    && (!matches!(step.values[2].as_str(), "Append rows" | UPSERT_BY_KEY)
                        || step.values[4] != "Show error"
                        || !matches!(step.values[3].parse::<usize>(), Ok(1..=10_000)))
                {
                    return Err("Use Append rows or Upsert by key, Show error and a batch size of 1–10,000.".into());
                }
                db_outputs.push((index, format!("db:{conn}/{table}")));
            }
            "write" if step.values[1] == "CSV" && csv_writer.is_none() => {
                check_name(&step.values[0]).map_err(|_| BAD_FILE)?;
                let name = format!("{}.csv", step.values[0]);
                csv_name(&name)?;
                csv_writer = Some((index, name));
            }
            // No implicit access for future components added to the desktop.
            // dbRow is explicitly excluded per Enterprise Architecture policy.
            "sample" | "generate" | "filter" | "select" | "rename" | "clean" | "replace"
            | "fill" | "unique" | "sort" | "limit" | "sampleRows" | "validate" | "add"
            | "split" | "merge" | "math" | "duplicate" | "map" | "parseFields" | "normalize"
            | "unpivot" | "runningTotal" | "joinRows" | "unionRows" | "group" | "denormalize"
            | "pivot" | "log" => {}
            _ => return Err(INVALID.into()),
        }
    }
    if !db_bindings.is_empty() {
        if csv_writer.is_some() && !db_outputs.is_empty() {
            return Err("Mixed CSV and DB outputs are not supported.".into());
        }
        if db_outputs.len() > 1 {
            return Err("Expected at most one DB output.".into());
        }
        let (terminal, output) = if let Some(pair) = db_outputs.into_iter().next() {
            pair
        } else if let Some(pair) = csv_writer {
            pair
        } else {
            return Err("Expected one DB output or CSV writer.".into());
        };
        check_connections(&project, &[terminal])?;
        db_bindings.sort();
        Ok((
            Plan {
                runtime: RUNTIME_DB.into(),
                inputs,
                db_bindings,
                output,
            },
            project,
        ))
    } else {
        let (writer, output) = csv_writer.ok_or("Expected one CSV writer.")?;
        check_connections(&project, &[writer])?;
        Ok((
            Plan {
                runtime: RUNTIME_CSV.into(),
                inputs,
                db_bindings: Vec::new(),
                output,
            },
            project,
        ))
    }
}
