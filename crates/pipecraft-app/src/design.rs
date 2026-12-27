//! Export a standalone design. This path never signs, stages, commits or uploads it.
//! The only input data is a serialized project, never a workspace directory scan.

use pipecraft_core::{
    error::CancelFlag,
    git,
    workspace::{atomic_write, check_name, read_limited, require_local, MAX_PROJECT_BYTES},
};
use ring::digest;
use std::{
    collections::HashMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

// The same allowlist, graph and runtime checks guard Studio, CI and the worker.
#[path = "../../pipecraft-agent/src/policy.rs"]
mod policy;
pub use policy::{
    validate as validate_for_agent, validate_bundled as validate_for_agent_bundled, Plan,
    RUNTIME_CSV, RUNTIME_DB,
};

pub fn validate_id(value: &str, label: &str) -> Result<(), String> {
    let ok = (1..=64).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_'))
        && check_name(value).is_ok();
    if ok {
        Ok(())
    } else {
        Err(format!(
            "Invalid {label}. Use 1–64 lowercase letters, digits, '-' or '_', starting with a letter or digit."
        ))
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    digest::digest(&digest::SHA256, bytes).as_ref().iter().fold(
        String::with_capacity(64),
        |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        },
    )
}

// Evaluation literals have no reliable secret type. Reject recognizable
// credential assignments and local paths, then show the exact bytes for review.
pub fn private_setting(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let text = lower.trim();
    if text.starts_with('/')
        || text.contains(r"\\")
        || text.contains("://")
        || text.contains(r":\")
        || text.contains(":/")
        || text.contains("-----begin ")
        || text.contains("bearer ")
        || text.contains("authorization:")
        || text.contains("protectedpassword")
        || text.contains("passwordenv")
        || text.contains("password_env")
    {
        return true;
    }
    let compact: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '_' | '-' | '"' | '\''))
        .collect();
    [
        "password",
        "passwd",
        "pwd",
        "token",
        "secret",
        "apikey",
        "privatekey",
        "connectionstring",
        "accesstoken",
        "accesskey",
        "authkey",
        "driver",
        "dsn",
    ]
    .iter()
    .any(|name| {
        compact
            .match_indices(name)
            .any(|(at, _)| compact[at + name.len()..].starts_with(['=', ':']))
    })
}

pub struct Design {
    job_id: String,
    json: String,
    pub runtime: String,
    pub digest: String,
}

impl Design {
    pub fn prepare(project_bytes: &[u8], job_id: &str) -> Result<Self, String> {
        Self::prepare_mode(project_bytes, job_id, None)
    }

    /// Development-only profile metadata can use the local worker's DB policy.
    pub fn for_local_development(
        project_bytes: &[u8],
        job_id: &str,
        bundle: bool,
    ) -> Result<String, String> {
        Ok(Self::prepare_mode(project_bytes, job_id, Some(bundle))?.json)
    }

    fn prepare_mode(project_bytes: &[u8], job_id: &str, local_bundle: Option<bool>) -> Result<Self, String> {
        validate_id(job_id, "job ID")?;
        let bundle = local_bundle.unwrap_or(false);
        let (plan, mut project) = policy::prepare_with_mode(project_bytes, !bundle)?;
        // prepare() resolves referenced constants, discards the raw context and
        // upgrades legacy sequences to graphs. Re-key those graphs deterministically.
        project.name = job_id.into();
        let mut keys = HashMap::new();
        for (i, step) in project.steps.iter_mut().enumerate() {
            if local_bundle.is_some()
                && step.id == "dbOutput"
                && step.values[2] == pipecraft_core::project::UPSERT_BY_KEY
            {
                return Err("Upsert by key requires a private PostgreSQL worker.".into());
            }
            if step.values.iter().any(|v| private_setting(v)) {
                return Err(format!(
                    "Step {} contains a path, URL or possible credential. Use a logical binding and remove sensitive literals.",
                    i + 1
                ));
            }
            step.label = None;
            let key = format!("step-{:03}", i + 1);
            keys.insert(std::mem::replace(&mut step.key, key.clone()), key);
        }
        for link in &mut project.links {
            link.name = None;
            link.from = keys.get(&link.from).ok_or("Invalid source step.")?.clone();
            link.to = keys.get(&link.to).ok_or("Invalid target step.")?.clone();
        }
        let bytes = project
            .serialize()
            .map_err(|_| "Cannot normalize project.")?;
        let rechecked = if bundle {
            validate_for_agent_bundled(&bytes)?
        } else {
            validate_for_agent(&bytes)?
        };
        if rechecked != plan {
            return Err("Export would change the deployment plan.".into());
        }
        Ok(Self {
            job_id: job_id.into(),
            runtime: plan.runtime,
            digest: sha256_hex(&bytes),
            json: String::from_utf8(bytes).map_err(|_| "Invalid project encoding.")?,
        })
    }

    pub fn json(&self) -> &str {
        &self.json
    }

    pub fn relative_path(&self) -> String {
        format!("designs/{}/project.flow.json", self.job_id)
    }

    /// Existing identical designs are safe to export twice. Replacing a
    /// different file always requires a separate, explicit user choice.
    pub fn export(
        &self,
        workspace: &Path,
        checkout: &Path,
        replace: bool,
    ) -> Result<PathBuf, String> {
        validate_checkout(workspace, checkout)?;
        let target = checkout.join(self.relative_path());
        require_local(&target).map_err(|e| e.to_string())?;
        for folder in [
            checkout.join("designs"),
            checkout.join("designs").join(&self.job_id),
        ] {
            if git::is_repository(&folder) {
                return Err("The design destination is inside another Git repository.".into());
            }
        }
        if target.exists() {
            let previous = read_limited(&target, MAX_PROJECT_BYTES).map_err(|e| e.to_string())?;
            if previous == self.json.as_bytes() {
                return Ok(target);
            }
            if !replace {
                return Err("A different design already exists. Review it before replacing it or use a new job ID.".into());
            }
        }
        let folder = target.parent().ok_or("Invalid design folder.")?;
        fs::create_dir_all(folder).map_err(|e| format!("Cannot create design folder. {e}"))?;
        atomic_write(&target, replace, |file| {
            file.write_all(self.json.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })
        .map_err(|e| format!("Cannot write design. {e}"))?;
        Ok(target)
    }
}

fn validate_checkout(workspace: &Path, checkout: &Path) -> Result<(), String> {
    const BAD_REPO: &str = "Select the root of a local, non-bare private Git checkout.";
    require_local(workspace).map_err(|e| e.to_string())?;
    require_local(&checkout.join(".git")).map_err(|e| e.to_string())?;
    if !git::is_repository(checkout) {
        return Err(BAD_REPO.into());
    }
    let root = fs::canonicalize(checkout).map_err(|_| BAD_REPO)?;
    let ws = fs::canonicalize(workspace).map_err(|_| "Cannot identify the workspace.")?;
    if root.starts_with(&ws) || ws.starts_with(&root) {
        return Err("Use a Git checkout separate from the Studio workspace.".into());
    }
    // rev-parse is local and read-only. Never invoke hooks, a remote or Git add.
    let check = git::run_git(
        checkout,
        &CancelFlag::new(),
        &["rev-parse", "--show-toplevel"],
    )
    .map_err(|e| e.to_string())?;
    if check.exit_code != 0
        || fs::canonicalize(check.output.trim_end()).map_err(|_| BAD_REPO)? != root
    {
        return Err(BAD_REPO.into());
    }
    Ok(())
}

#[cfg(test)]
#[path = "design_tests.rs"]
mod tests;
