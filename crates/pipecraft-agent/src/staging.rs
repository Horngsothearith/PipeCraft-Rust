//! The runner receives a copy of a pinned snapshot. Its writable files are
//! untrusted until the entire child tree is gone and validation has finished.
use crate::{control::Claim, policy::Plan, release::Release, store::*};
use anyhow::{ensure, Context, Result};
use pipecraft_core::workspace::{
    check_input_name, check_name, read_limited, require_local, MAX_INPUT_BYTES,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::{Path, PathBuf},
};

#[derive(Deserialize, Serialize, Debug)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    digest: String,
    scope: Scope,
    inputs: BTreeMap<String, String>,
}

pub fn stage_input(store: &Store, source: &Path) -> Result<()> {
    let source = absolute(source)?;
    let name = source
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid input filename")?;
    check_input_name(name, &[".csv"])?;
    ensure!(
        !name.starts_with('.') && !name.contains('~'),
        "invalid input filename"
    );
    let bytes = read_limited(&source, MAX_INPUT_BYTES)?;
    let dir = store.root.join("input");
    write(&dir.join(name), &bytes, true)?;
    write(
        &dir.join(format!("{name}.ready")),
        sha(&bytes).as_bytes(),
        true,
    )
}

struct TempDir(Option<PathBuf>);
impl Drop for TempDir {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            if require_local(path).is_ok() {
                let _ = fs::remove_dir_all(path);
            }
        }
    }
}

fn snapshot(store: &Store, job: &Claim, plan: &Plan, target: &Path) -> Result<()> {
    let dir = store.root.join("snapshots").join(&job.run_id);
    let manifest = dir.join("snapshot.json");
    require_local(&dir)?;
    if !dir.try_exists()? {
        // A new lease with external inputs must never silently resample
        // a landing zone when a previous snapshot is unavailable.
        ensure!(
            job.attempt == 1 || plan.inputs.is_empty(),
            "missing previous input snapshot"
        );
        let mut inputs = BTreeMap::new();
        let tmp = store
            .root
            .join("snapshots")
            .join(format!(".tmp-{}", nonce()?));
        mkdir(&tmp)?;
        let mut guard = TempDir(Some(tmp.clone()));
        for name in &plan.inputs {
            let landing = store.root.join("input");
            let bytes = read_limited(&landing.join(name), MAX_INPUT_BYTES)?;
            let mark = read_limited(&landing.join(format!("{name}.ready")), 64)?;
            let hash = sha(&bytes);
            ensure!(hash.as_bytes() == mark, "missing or changed input marker");
            write(&tmp.join(name), &bytes, false)?;
            inputs.insert(name.clone(), hash);
        }
        save(
            &tmp.join("snapshot.json"),
            &Snapshot {
                digest: job.digest.clone(),
                scope: store.cfg.scope.clone(),
                inputs,
            },
            false,
        )?;
        pipecraft_core::workspace::rename_noreplace(&tmp, &dir)?;
        guard.0 = None;
    }
    let pin: Snapshot = load(&manifest)?;
    ensure!(
        pin.digest == job.digest
            && pin.scope == store.cfg.scope
            && pin.inputs.len() == plan.inputs.len(),
        "run ID is pinned to another release or scope"
    );
    for name in &plan.inputs {
        let bytes = read_limited(&dir.join(name), MAX_INPUT_BYTES)?;
        ensure!(
            pin.inputs.get(name) == Some(&sha(&bytes)),
            "snapshot digest mismatch"
        );
        write(&target.join(name), &bytes, false)?;
    }
    Ok(())
}

pub fn verify_connections_exist(store: &Store, bindings: &[String]) -> Result<()> {
    for name in bindings {
        check_name(name)?;
        let src = store.root.join("connections").join(format!("{name}.db.json"));
        require_local(&src)?;
        ensure!(src.is_file(), "missing connection binding");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            ensure!(
                fs::metadata(&src)?.mode() & 0o077 == 0,
                "connection profile permissions too broad"
            );
        }
    }
    Ok(())
}


#[derive(serde::Deserialize)]
struct BundledConnection {
    #[serde(flatten)]
    profile: pipecraft_core::database::DbProfile,
    #[serde(default)]
    password: String,
}

/// Build an attempt workspace populated with DB connection profiles (local `<state>/connections/`
/// takes precedence; otherwise falls back to verified bundled `connections.json` in the artifact).
/// If `PIPECRAFT_LOCALHOST_HOST` is set (e.g. `host.docker.internal` in Docker), rewrites
/// `localhost`/`127.0.0.1` inside the attempt copy only.
pub fn new_db_bundled_attempt(store: &Store, job: &Claim, release: &Release) -> Result<Attempt> {
    let attempt = Attempt::new(store, job, release)?;
    let conn_dir = attempt.0.join("Workspace").join("Connections");
    mkdir(&conn_dir)?;
    let bundled_map: std::collections::BTreeMap<String, BundledConnection> =
        if release.has_connections {
            let path = store
                .root
                .join("registry")
                .join(&job.digest)
                .join("connections.json");
            let bytes = read_limited(&path, 256 * 1024)?;
            serde_json::from_slice(&bytes).context("invalid bundled connections.json")?
        } else {
            std::collections::BTreeMap::new()
        };
    let localhost_override = std::env::var("PIPECRAFT_LOCALHOST_HOST")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    for name in &release.plan.db_bindings {
        check_name(name)?;
        let local_path = store.root.join("connections").join(format!("{name}.db.json"));
        let dest = conn_dir.join(format!("{name}.db.json"));
        let mut profile = if local_path.is_file() {
            pipecraft_core::database::DbProfile::from_file(&local_path)?
        } else if let Some(entry) = bundled_map.get(name) {
            let mut p = entry.profile.clone();
            p.name = name.clone();
            if !entry.password.is_empty() && p.password_env.trim().is_empty() {
                p.plain_password = entry.password.clone();
            }
            p
        } else {
            anyhow::bail!("missing connection binding");
        };
        if let Some(ref target_host) = localhost_override {
            let h = profile.host.trim().to_ascii_lowercase();
            if h == "localhost" || h == "127.0.0.1" {
                profile.host = target_host.clone();
            }
        }
        let disk_bytes = profile.serialize()?;
        write(&dest, &disk_bytes, true)?;
    }
    Ok(attempt)
}

pub struct Attempt(pub PathBuf);
impl Attempt {
    pub fn new(store: &Store, job: &Claim, release: &Release) -> Result<Self> {
        let path = store.root.join("work").join(nonce()?);
        require_local(&path)?;
        fs::create_dir(&path)?;
        let attempt = Self(path);
        write(
            &attempt.0.join("project.flow.json"),
            &release.project,
            false,
        )?;
        let input = attempt.0.join("Workspace").join("Input");
        mkdir(&input)?;
        snapshot(store, job, &release.plan, &input)?;
        Ok(attempt)
    }


    pub fn validate(&self, output: &str) -> Result<(Counts, Vec<u8>)> {
        let dir = self.0.join("Workspace").join("Output");
        require_local(&dir)?;
        let mut files = fs::read_dir(&dir)?;
        let entry = files.next().context("no output")??;
        ensure!(
            entry.file_name() == output && entry.file_type()?.is_file() && files.next().is_none(),
            "unexpected output"
        );
        let bytes = read_limited(&entry.path(), MAX_OUTPUT)?;
        let counts: Counts = load(&self.0.join("result.json"))?;
        verify_csv(&bytes, counts.rows)?;
        Ok((counts, bytes))
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        if require_local(&self.0).is_ok() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    pub rows: u64,
    pub rejected: u64,
}

pub(crate) fn verify_csv(bytes: &[u8], expected: u64) -> Result<()> {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    ensure!(
        !bytes.is_empty() && !bytes.contains(&0),
        "empty or binary CSV"
    );
    let mut reader = csv::ReaderBuilder::new().flexible(false).from_reader(bytes);
    let mut seen = HashSet::new();
    let header = reader.headers()?;
    ensure!(
        !header.is_empty()
            && header.iter().all(|h| {
                let trimmed = h.trim();
                !trimmed.is_empty() && seen.insert(trimmed.to_lowercase())
            }),
        "invalid CSV header"
    );
    let mut row = csv::StringRecord::new();
    let mut count = 0;
    while reader.read_record(&mut row)? {
        count += 1;
    }
    ensure!(
        count == expected,
        "CSV row count differs from runner report"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verify_rows_schema_and_quoted_records() {
        verify_csv(b"Name,Value\r\n\"Mary\nJane\",5\r\n", 1).unwrap();
        for bad in [
            b"a,b\n1\n".as_slice(),
            b"a,A\n1,2\n",
            b"a,\n1,2\n",
            b"a,b\n",
            b"a,b\n1,\xff\n",
        ] {
            assert!(verify_csv(bad, 1).is_err());
        }
    }

    #[test]
    fn verify_csv_utf8_bom_and_unicode_headers() {
        verify_csv("\u{feff}名前,Café\r\n太郎,5\r\n".as_bytes(), 1).unwrap();
        assert!(verify_csv(b"\xef\xbb\xbf", 0).is_err());
        assert!(verify_csv("\u{feff}a,A\n1,2\n".as_bytes(), 1).is_err());
        assert!(verify_csv("Café,café\n1,2\n".as_bytes(), 1).is_err());
        assert!(verify_csv(" Café ,café\n1,2\n".as_bytes(), 1).is_err());
    }
}
