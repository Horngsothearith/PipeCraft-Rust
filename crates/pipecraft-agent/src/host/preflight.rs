//! Native services must pass these checks under their own identity before
//! reporting local readiness. No private data or network access is needed.
use crate::{
    control, postgres,
    store::{nonce, Store},
};
use anyhow::{ensure, Context, Result};
use pipecraft_core::workspace::{read_limited, require_local};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

fn check_database(store: &Store) -> Result<()> {
    let mut count = 0;
    for entry in fs::read_dir(store.root.join("connections"))? {
        let entry = entry?;
        let file = entry.file_name();
        let Some(name) = file.to_str().and_then(|s| s.strip_suffix(".db.json")) else {
            continue;
        };
        let (profile, _) = postgres::binding(store, name)?;
        ensure!(
            profile.use_tls
                && !profile.password_env.trim().is_empty()
                && profile.protected_password.is_empty()
                && !profile.resolve_password()?.is_empty(),
            "invalid database credentials or transport"
        );
        count += 1;
    }
    ensure!(count > 0, "missing database profiles");
    let ca = std::env::var_os("PGSSLROOTCERT").context("missing database CA file")?;
    let ca = Path::new(&ca);
    ensure!(
        ca.is_absolute()
            && !reqwest::Certificate::from_pem_bundle(&read_limited(ca, 1024 * 1024)?)?.is_empty(),
        "invalid database CA file"
    );
    Ok(())
}

fn check_provisioning(store: &Store) -> Result<()> {
    ensure!(
        store.cfg.endpoint.is_some()
            && !store.cfg.dev_loopback
            && store.cfg.uses_private_registry(),
        "native services require a private registry and mTLS control endpoint"
    );
    let trust = store.root.join("trust");
    ensure!(
        !trust.join("token").try_exists()?,
        "remove development tokens"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            fs::metadata(trust.join("client.pem"))?.mode() & 0o077 == 0,
            "client key must be owner-only"
        );
    }
    let release = store.trust("release.pub", 32)?;
    let approval = store.trust("approval.pub", 32)?;
    ensure!(
        release.len() == 32
            && approval.len() == 32
            && release != approval
            && release.iter().any(|&b| b != 0)
            && approval.iter().any(|&b| b != 0),
        "invalid release or approval trust"
    );
    // Build the same client as the worker. No registration, claim or DNS lookup.
    control::tls_builder(store, "client.pem")?.build()?;
    if store.cfg.allow_db {
        check_database(store).context("database profile preflight failed")?;
    }
    Ok(())
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        if require_local(&self.0).is_ok() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

fn check_runner(store: &Store) -> Result<()> {
    let path = store
        .root
        .join("work")
        .join(format!(".preflight-{}", nonce()?));
    fs::create_dir(&path)?;
    let scratch = Scratch(path);
    let workspace = scratch.0.join("Workspace");
    fs::create_dir(&workspace)?;
    fs::create_dir(workspace.join("Input"))?;
    fs::write(
        scratch.0.join("project.flow.json"),
        include_bytes!("../../fixtures/orders/project.flow.json"),
    )?;
    let exe = std::env::current_exe()?
        .with_file_name(format!("pipecraft-runner{}", std::env::consts::EXE_SUFFIX));
    let mut child = super::launch(&exe, &scratch.0, store.cfg.memory_mb, 15)?;
    loop {
        if let Some(success) = child.try_wait()? {
            ensure!(success, "runner probe failed");
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    drop(child);
    let expected = include_bytes!("../../fixtures/orders/expected.csv");
    ensure!(
        read_limited(&workspace.join("Output/paid-orders.csv"), expected.len())? == expected,
        "runner probe output mismatch"
    );
    Ok(())
}

pub fn check_service(store: &Store) -> Result<()> {
    check_provisioning(store).context("service provisioning failed")?;
    check_runner(store).context("service sandbox preflight failed")
}
