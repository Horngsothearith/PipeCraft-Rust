//! Single-attempt worker. Only the supervisor publishes outside the attempt.
pub mod policy;

use pipecraft_core::{
    engine::run_project,
    error::{CancelFlag, FlowError, FlowResult},
    workspace::{open_empty, read_limited, require_local, Workspace, MAX_PROJECT_BYTES},
};
use serde::Serialize;
use std::{env, fs, io::Write, path::Path, process::ExitCode};

const MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Serialize)]
struct Counts {
    rows: usize,
    rejected: usize,
}

fn invalid() -> FlowError {
    FlowError::invalid("Attempt failed.")
}

// Only an actual AppContainer may rely on the parent having inspected the
// ancestors above the attempt. Standalone execution retains the full checks.
#[cfg(windows)]
fn in_app_container() -> std::io::Result<bool> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Security::{GetTokenInformation, TokenIsAppContainer, TOKEN_QUERY},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    let mut raw = std::ptr::null_mut();
    let mut value = 0u32;
    let mut bytes = 0u32;
    // SAFETY: the token is owned through the query and the two output
    // buffers are initialized, sized and valid for both Windows API calls.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(raw);
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenIsAppContainer,
            (&mut value as *mut u32).cast(),
            std::mem::size_of_val(&value) as u32,
            &mut bytes,
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(value != 0)
}

fn check_files(directory: &Path, expected: &[String]) -> FlowResult<()> {
    let mut count = 0;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|_| invalid())?;
        if !expected.contains(&name) || !entry.file_type()?.is_file() {
            return Err(invalid());
        }
        count += 1;
    }
    if count != expected.len() {
        return Err(invalid());
    }
    Ok(())
}

fn run(attempt: &Path) -> FlowResult<()> {
    #[cfg(windows)]
    if in_app_container()? {
        pipecraft_core::workspace::restrict_to_attempt(attempt)?;
    }
    require_local(attempt)?;
    let bytes = read_limited(&attempt.join("project.flow.json"), MAX_PROJECT_BYTES)?;
    let (plan, project) = policy::prepare(&bytes).map_err(FlowError::invalid)?;
    if plan.runtime != policy::RUNTIME_CSV || !plan.db_bindings.is_empty() {
        return Err(invalid());
    }
    let writer = project
        .steps
        .iter()
        .position(|s| s.id == "write")
        .ok_or_else(invalid)?;
    let workspace = Workspace::open_attempt(attempt)?;
    check_files(&workspace.input_dir(), &plan.inputs)?;
    check_files(&workspace.output_dir(), &[])?;
    let status_path = attempt.join("result.json");
    require_local(&status_path)?;
    let reserved = status_path
        .try_exists()?
        .then(|| open_empty(&status_path))
        .transpose()?;

    let result = run_project(&workspace, &project, true, &CancelFlag::new());
    let expected = std::slice::from_ref(&plan.output);
    if result.error.is_some() || result.exported_files != expected {
        return Err(invalid());
    }
    check_files(&workspace.output_dir(), expected)?;
    let size = fs::metadata(workspace.output_dir().join(&plan.output))?.len();
    if size == 0 || size > MAX_OUTPUT_BYTES {
        return Err(invalid());
    }
    let counts = Counts {
        rows: result
            .frames
            .get(writer)
            .and_then(Option::as_ref)
            .ok_or_else(invalid)?
            .total_rows,
        rejected: result.rejected.values().map(|s| s.total_rows).sum(),
    };
    // The supervisor reserves this single file and accepts it only after a
    // successful exit. Do not copy engine previews, logs or error strings.
    let mut status = match reserved {
        Some(file) => file,
        None => open_empty(&status_path)?,
    };
    status.write_all(&serde_json::to_vec(&counts).map_err(|_| invalid())?)?;
    status.sync_all()?;
    Ok(())
}

fn main() -> ExitCode {
    // Neither application errors nor panic diagnostics may leak project data.
    std::panic::set_hook(Box::new(|_| {}));
    let mut args = env::args_os().skip(1);
    let (Some(dir), None) = (args.next(), args.next()) else {
        return ExitCode::FAILURE;
    };
    if run(Path::new(&dir)).is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::{
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    struct Attempt(PathBuf);

    impl Attempt {
        fn new(project: &[u8]) -> Self {
            let id = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = env::temp_dir().join(format!("pc-worker-{}-{id}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            fs::create_dir_all(dir.join("Workspace/Input")).unwrap();
            fs::write(dir.join("project.flow.json"), project).unwrap();
            fs::File::create_new(dir.join("result.json")).unwrap();
            Self(dir)
        }
    }

    impl Drop for Attempt {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn fixture(case: &str, file: &str) -> Vec<u8> {
        fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("fixtures")
                .join(case)
                .join(file),
        )
        .unwrap()
    }

    fn plan(project: &Value) -> Result<policy::Plan, String> {
        policy::validate(&serde_json::to_vec(project).unwrap())
    }

    fn sequence() -> Value {
        json!({"version":1,"name":"Import","steps":[
            {"component":"read","values":["source.csv"]},
            {"component":"write","values":["result","CSV"]}
        ]})
    }

    #[test]
    fn studio_exports_match_and_reuse_is_denied() {
        for (case, output, rows, rejected) in [
            ("orders", "paid-orders.csv", 9, 3),
            ("regional", "regional-sales.csv", 4, 3),
            ("unicode", "international.csv", 3, 0),
        ] {
            let attempt = Attempt::new(&fixture(case, "project.flow.json"));
            if case == "unicode" {
                fs::write(
                    attempt.0.join("Workspace/Input").join(output),
                    fixture(case, output),
                )
                .unwrap();
            }
            run(&attempt.0).unwrap();
            assert!(run(&attempt.0).is_err());
            let dir = attempt.0.join("Workspace/Output");
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
            assert!(!attempt.0.join("Workspace/Connections").exists());
            assert_eq!(
                fs::read(dir.join(output)).unwrap(),
                fixture(case, "expected.csv")
            );
            let status = fs::read(attempt.0.join("result.json")).unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&status).unwrap(),
                json!({"rows": rows,"rejected": rejected})
            );
        }
    }

    #[test]
    fn bad_or_unexpected_inputs_do_not_report_success() {
        let attempt = Attempt::new(&serde_json::to_vec(&sequence()).unwrap());
        let input = attempt.0.join("Workspace/Input");
        assert!(run(&attempt.0).is_err());
        fs::write(input.join("source.csv"), [0xff]).unwrap();
        assert!(run(&attempt.0).is_err());
        fs::write(input.join("source.csv"), b"ID\n1\n").unwrap();
        fs::write(input.join("extra.csv"), b"ID\n2\n").unwrap();
        assert!(run(&attempt.0).is_err());
        assert_eq!(
            fs::read_dir(attempt.0.join("Workspace/Output"))
                .unwrap()
                .count(),
            0
        );
        assert_eq!(
            fs::metadata(attempt.0.join("result.json")).unwrap().len(),
            0
        );
    }

    #[test]
    fn context_resolves_before_portable_filename_checks() {
        let mut project = sequence();
        project["steps"][1]["values"][0] = json!("${dest}");
        project["context"] = json!("dest=approved");
        let expected = plan(&project).unwrap();
        assert_eq!(expected.inputs, ["source.csv"]);
        assert_eq!(expected.output, "approved.csv");
        for context in [
            "dest=../private",
            "dest=C:\\private",
            "dest=NUL",
            "dest= name",
            "dest=name ",
            "dest=one\ndest=two",
            "other=unset",
            "dest=${unset}",
            "dest=name\n1key=x",
            "dest=name\nDB_PASSWORD=do-not-report",
        ] {
            project["context"] = json!(context);
            let failure = plan(&project).unwrap_err();
            assert!(!failure.contains("do-not-report"));
        }
        let extras = (0..128)
            .map(|i| format!("k{i}=value"))
            .collect::<Vec<_>>()
            .join("\n");
        project["context"] = json!(format!("dest=approved\n{extras}"));
        assert!(plan(&project).is_err());
    }

    #[test]
    fn csv_inputs_are_deduplicated_and_bounded() {
        let mut project = sequence();
        project["steps"]
            .as_array_mut()
            .unwrap()
            .insert(1, json!({"component":"append","values":["source.csv"]}));
        assert_eq!(plan(&project).unwrap().inputs, ["source.csv"]);
        for name in [
            "SOURCE.csv",
            "../other.csv",
            "a.tsv",
            "app~1.csv",
            "${source}.csv",
            "COM1.csv",
        ] {
            project["steps"][1]["values"][0] = json!(name);
            assert!(plan(&project).is_err());
        }
        project["steps"][1]["values"][0] = json!("other.csv");
        for n in 0..6 {
            project["steps"].as_array_mut().unwrap().insert(
                1,
                json!({"component":"append","values":[format!("{n}.csv")]}),
            );
        }
        assert_eq!(plan(&project).unwrap().inputs.len(), 8);
        project["steps"]
            .as_array_mut()
            .unwrap()
            .insert(1, json!({"component":"append","values":["last.csv"]}));
        assert!(plan(&project).is_err());
    }

    #[test]
    fn unsupported_payloads_and_drafts_are_denied() {
        let mut project = sequence();
        project["steps"][0] = json!({"component":"paste","values":["Comma","ID\n1"]});
        assert!(plan(&project).is_err());
        project["steps"][0] = json!({"component":"dbInput","values":["saved","SELECT 1","1000"]});
        let db_plan = plan(&project).unwrap();
        assert_eq!(db_plan.runtime, policy::RUNTIME_DB);
        assert_eq!(db_plan.db_bindings, ["saved"]);
        assert_eq!(db_plan.output, "result.csv");
        let db_attempt = Attempt::new(&serde_json::to_vec(&project).unwrap());
        assert!(run(&db_attempt.0).is_err());
        let mut project = sequence();
        project["steps"][0]["sql"] = json!("unknown");
        assert!(plan(&project).is_err());
        let mut project = sequence();
        project["steps"][1]["values"][1] = json!("TSV");
        assert!(plan(&project).is_err());
        let graph: Value = serde_json::from_slice(&fixture("orders", "project.flow.json")).unwrap();
        let mut missing = graph.clone();
        missing["links"].as_array_mut().unwrap().pop();
        assert!(plan(&missing).is_err());
        let mut duplicate = graph.clone();
        duplicate["steps"][4]["component"] = json!("write");
        duplicate["steps"][4]["values"] = json!(["second", "CSV"]);
        assert!(plan(&duplicate).is_err());
        let mut disconnected = graph;
        let steps = disconnected["steps"].as_array_mut().unwrap();
        steps.push(json!({"component":"sample","values":[],"key":"extra"}));
        steps.push(json!({"component":"log","values":[],"key":"sink"}));
        disconnected["links"]
            .as_array_mut()
            .unwrap()
            .push(json!({"from":"extra","to":"sink"}));
        assert!(plan(&disconnected).is_err());
    }

    #[test]
    fn db_policy_sorts_bindings_and_rejects_dbrow_or_mixed_outputs() {
        let db_graph = json!({
            "version": 2,
            "name": "Sync",
            "steps": [
                {"component": "dbInput", "values": ["zeta_pg", "SELECT id FROM src", "100"], "key": "src", "x": 0, "y": 0},
                {"component": "dbOutput", "values": ["alpha_pg", "public.dst", "Append rows", "500", "Show error"], "key": "dst", "x": 200, "y": 0}
            ],
            "links": [
                {"from": "src", "to": "dst"}
            ]
        });
        let p = plan(&db_graph).unwrap();
        assert_eq!(p.runtime, policy::RUNTIME_DB);
        assert_eq!(p.db_bindings, ["alpha_pg", "zeta_pg"]);
        assert_eq!(p.output, "db:alpha_pg/public.dst");

        let db_row = json!({
            "version": 2,
            "name": "BadRow",
            "steps": [
                {"component": "dbInput", "values": ["pg", "SELECT 1", "10"], "key": "src", "x": 0, "y": 0},
                {"component": "dbRow", "values": ["pg", "DELETE FROM t", "Run once"], "key": "row", "x": 150, "y": 0},
                {"component": "log", "values": [], "key": "sink", "x": 300, "y": 0}
            ],
            "links": [
                {"from": "src", "to": "row"},
                {"from": "row", "to": "sink"}
            ]
        });
        assert!(plan(&db_row).is_err());

        let mixed = json!({
            "version": 2,
            "name": "Mixed",
            "steps": [
                {"component": "dbInput", "values": ["pg", "SELECT 1", "10"], "key": "src", "x": 0, "y": 0},
                {"component": "duplicate", "values": [], "key": "dup", "x": 150, "y": 0},
                {"component": "dbOutput", "values": ["pg", "public.dst", "Append rows", "500", "Show error"], "key": "dst", "x": 300, "y": 0},
                {"component": "write", "values": ["out", "CSV"], "key": "csv", "x": 300, "y": 100}
            ],
            "links": [
                {"from": "src", "to": "dup"},
                {"from": "dup", "to": "dst"},
                {"from": "dup", "to": "csv"}
            ]
        });
        assert!(plan(&mixed).is_err());

        // Runner must strictly refuse db-v1 even when attempt directory is valid.
        let attempt = Attempt::new(&serde_json::to_vec(&db_graph).unwrap());
        assert!(run(&attempt.0).is_err());
    }
}
