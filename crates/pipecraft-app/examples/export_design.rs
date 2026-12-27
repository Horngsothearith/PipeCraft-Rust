//! Headless equivalent of Studio's Publish > Private Git export.
use pipecraft_app::design::Design;
use pipecraft_core::workspace::{read_limited, MAX_PROJECT_BYTES};
use std::process::ExitCode;

fn export() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    const USAGE: &str =
        "Usage: export_design <project.flow.json> <private-checkout> <job-id> [--replace]";
    let replace = args.len() == 4 && args[3] == "--replace";
    if args.len() != 3 && !replace {
        return Err(USAGE.into());
    }
    let source = std::path::absolute(&args[0]).map_err(|e| e.to_string())?;
    let checkout = std::path::absolute(&args[1]).map_err(|e| e.to_string())?;
    let job_id = args[2].to_str().ok_or(USAGE)?;
    let bytes = read_limited(&source, MAX_PROJECT_BYTES).map_err(|e| e.to_string())?;
    let prepared = Design::prepare(&bytes, job_id)?;
    let parent = source.parent().ok_or(USAGE)?;
    let workspace = parent
        .ancestors()
        .find(|path| {
            path.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("Workspace"))
        })
        .unwrap_or(parent);
    let target = prepared.export(workspace, &checkout, replace)?;
    println!(
        "{}",
        serde_json::json!({
            "design": target, "runtime": prepared.runtime, "digest": prepared.digest
        })
    );
    Ok(())
}

fn main() -> ExitCode {
    match export() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Cannot export design. {e}");
            ExitCode::FAILURE
        }
    }
}
