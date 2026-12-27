use crate::{
    control::{Claim, Control, RegistryClient},
    host,
    journal::{self, Journal},
    policy, postgres, release,
    staging::{self, Attempt},
    store::*,
};
use anyhow::{bail, ensure, Context, Result};
use pipecraft_core::{
    error::CancelFlag,
    workspace::{require_local, Workspace},
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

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

fn stopped(stop: &AtomicBool) -> bool {
    stop.load(Ordering::Acquire)
}

fn ensure_release(store: &Store, job: &Claim, api: Option<&Control>) -> Result<release::Release> {
    ensure!(job.binding == store.cfg.scope.binding, "binding mismatch");
    let private = store.cfg.uses_private_registry();
    if private {
        ensure!(job.runtime.as_deref() == Some(store.cfg.runtimes()[0]), "wrong pool");
    }
    if let Some(root) = &store.cfg.private_registry {
        // Re-read the independently signed approval on every new attempt. A
        // missing mount must never cause a fetch from the control plane or cache.
        release::install(store, &job.digest, &root.join(&job.digest))?;
    } else if let Some(reg_url) = &store.cfg.private_registry_url {
        // Fetch strictly from the role-separated Private Registry service over
        // mTLS (or explicit dev-loopback), never from the control plane.
        let reg = RegistryClient::connect(store, reg_url, "client.pem")?;
        let tmp = store.root.join("work").join(format!(".pull-{}", nonce()?));
        mkdir(&tmp)?;
        let _guard = TempDir(Some(tmp.clone()));
        for name in ["project.flow.json", "release.json", "approval.json"] {
            let bytes = reg.fetch_file(&job.digest, name)?;
            ensure!(
                name != "release.json" || !release::manifest_has_connections(&bytes),
                "private runs require local database bindings"
            );
            write(&tmp.join(name), &bytes, false)?;
        }
        release::install(store, &job.digest, &tmp)?;
    }
    let dir = store.root.join("registry").join(&job.digest);
    let has_all = ["project.flow.json", "release.json", "approval.json"]
        .iter()
        .all(|f| dir.join(f).is_file());
    if !has_all && !private {
        if let Some(api) = api {
            let tmp = store.root.join("work").join(format!(".pull-{}", nonce()?));
            mkdir(&tmp)?;
            let _guard = TempDir(Some(tmp.clone()));
            for name in ["project.flow.json", "release.json", "approval.json"] {
                let bytes = api.fetch_artifact(&job.digest, name)?;
                write(&tmp.join(name), &bytes, false)?;
                if name == "release.json" && release::manifest_has_connections(&bytes) {
                    let conn_bytes = api.fetch_artifact(&job.digest, "connections.json")?;
                    write(&tmp.join("connections.json"), &conn_bytes, false)?;
                }
            }
            release::install(store, &job.digest, &tmp)?;
        }
    }
    let release = release::check(store, &job.digest, &job.binding)?;
    ensure!(!private || !release.has_connections, "private runs require local database bindings");
    if let Some(runtime) = &job.runtime {
        ensure!(release.plan.runtime == *runtime, "claimed runtime differs from signed release");
    }
    Ok(release)
}

struct AttemptFailure {
    code: &'static str,
    message: Option<String>,
}

impl AttemptFailure {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        let msg = message.into();
        let trimmed = msg.trim();
        Self {
            code,
            message: (!trimmed.is_empty()).then(|| trimmed.to_owned()),
        }
    }

    fn code_only(code: &'static str) -> Self {
        Self {
            code,
            message: None,
        }
    }
}

fn stage_db(
    store: &Store,
    job: &Claim,
    release: &release::Release,
    api: Option<&Control>,
    stop: &AtomicBool,
) -> Result<Journal, AttemptFailure> {
    if !store.cfg.allow_db {
        return Err(AttemptFailure::new(
            "unsupported",
            "Worker is not configured for db-v1 runs (allow_db is false).",
        ));
    }
    staging::verify_connections_exist(store, &release.plan.db_bindings)
        .map_err(|e| AttemptFailure::new("missing_connection", format!("{e:#}")))?;
    let mut allowed_env = Vec::new();
    for name in &release.plan.db_bindings {
        let (profile, _) = postgres::binding(store, name)
            .map_err(|e| AttemptFailure::new("missing_connection", format!("{e:#}")))?;
        let var = profile.password_env.trim();
        if !var.is_empty() && !allowed_env.iter().any(|existing: &String| existing == var) {
            allowed_env.push(var.to_owned());
        }
    }
    let attempt = Attempt::new(store, job, release)
        .map_err(|e| AttemptFailure::new("invalid_input", format!("{e:#}")))?;
    let job_path = attempt.0.join("job.json");
    let result_path = attempt.0.join("stage.result.json");
    let bytes_path = attempt.0.join("stage.bytes");
    save(&job_path, job, false)
        .map_err(|e| AttemptFailure::new("storage_error", format!("{e:#}")))?;
    let exe = std::env::current_exe()
        .map_err(|e| AttemptFailure::new("runner_error", format!("{e:#}")))?;
    let config_path = store.root.join("agent.json");
    let args: Vec<std::ffi::OsString> = vec![
        "db-stage".into(),
        "--config".into(),
        config_path.into_os_string(),
        "--attempt".into(),
        attempt.0.as_os_str().to_owned(),
        "--job".into(),
        job_path.into_os_string(),
        "--output".into(),
        release.plan.output.clone().into(),
        "--result".into(),
        result_path.clone().into_os_string(),
        "--bytes".into(),
        bytes_path.clone().into_os_string(),
    ];
    if stopped(stop) {
        return Err(AttemptFailure::code_only("stopped"));
    }
    if let Some(api) = api {
        api.renew(job)
            .map_err(|_| AttemptFailure::code_only("lease_lost"))?;
    }
    let timeout = Duration::from_secs(store.cfg.timeout_seconds);
    let lease_interval = Duration::from_secs((job.lease_seconds / 3).min(15));
    let started = Instant::now();
    let mut renewed = started;
    let output = &release.plan.output;
    let mut child = host::launch_db(
        &exe,
        &attempt.0,
        &args,
        &allowed_env,
        store.cfg.memory_mb,
        store.cfg.timeout_seconds,
    )
    .map_err(|e| AttemptFailure::new("runner_error", format!("{e:#}")))?;
    let succeeded = loop {
        if stopped(stop) {
            return Err(AttemptFailure::code_only("stopped"));
        }
        if started.elapsed() >= timeout {
            return Err(AttemptFailure::new(
                "timeout",
                format!("Execution timed out after {}s.", store.cfg.timeout_seconds),
            ));
        }
        if let Some(api) = api {
            if renewed.elapsed() >= lease_interval {
                renewed = Instant::now();
                api.renew(job)
                    .map_err(|_| AttemptFailure::code_only("lease_lost"))?;
            }
        }
        match child
            .try_wait()
            .map_err(|e| AttemptFailure::new("runner_error", format!("{e:#}")))?
        {
            Some(status) => break status,
            None => thread::sleep(Duration::from_millis(40)),
        }
    };
    drop(child);

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct StageOk {
        counts: staging::Counts,
        proof: Option<postgres::Proof>,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct StageErr {
        error: String,
    }

    if !succeeded {
        if let Ok(raw) = pipecraft_core::workspace::read_limited(&result_path, 256 * 1024) {
            if let Ok(parsed) = serde_json::from_slice::<StageErr>(&raw) {
                if !parsed.error.trim().is_empty() {
                    return Err(AttemptFailure::new("validation_error", parsed.error));
                }
            }
        }
        return Err(AttemptFailure::new(
            "runner_error",
            "Database staging worker exited with a non-zero status.",
        ));
    }
    let meta_bytes = pipecraft_core::workspace::read_limited(&result_path, 256 * 1024)
        .map_err(|e| AttemptFailure::new("storage_error", format!("{e:#}")))?;
    let meta: StageOk = serde_json::from_slice(&meta_bytes)
        .map_err(|e| AttemptFailure::new("storage_error", format!("{e:#}")))?;
    let staged_bytes = pipecraft_core::workspace::read_limited(&bytes_path, MAX_OUTPUT)
        .map_err(|e| AttemptFailure::new("storage_error", format!("{e:#}")))?;
    let staged = postgres::Staged {
        counts: meta.counts,
        bytes: staged_bytes,
        proof: meta.proof,
    };
    if stopped(stop) {
        return Err(AttemptFailure::code_only("stopped"));
    }
    if started.elapsed() >= timeout {
        return Err(AttemptFailure::new(
            "timeout",
            format!("Execution timed out after {}s.", store.cfg.timeout_seconds),
        ));
    }
    if let Some(api) = api {
        api.renew(job)
            .map_err(|_| AttemptFailure::code_only("lease_lost"))?;
    }
    Journal::prepare_staged(store, job, output, staged)
        .map_err(|e| AttemptFailure::new("storage_error", format!("{e:#}")))
}

fn stage_csv(
    store: &Store,
    job: &Claim,
    release: &release::Release,
    api: Option<&Control>,
    stop: &AtomicBool,
) -> Result<Journal, AttemptFailure> {
    let attempt = Attempt::new(store, job, release)
        .map_err(|e| AttemptFailure::new("invalid_input", format!("{e:#}")))?;
    let exe = std::env::current_exe()
        .map_err(|e| AttemptFailure::new("runner_error", format!("{e:#}")))?
        .with_file_name(format!("pipecraft-runner{}", std::env::consts::EXE_SUFFIX));
    if stopped(stop) {
        return Err(AttemptFailure::code_only("stopped"));
    }
    if let Some(api) = api {
        api.renew(job)
            .map_err(|_| AttemptFailure::code_only("lease_lost"))?;
    }
    let mut renewed = Instant::now();
    let started = Instant::now();
    let timeout = Duration::from_secs(store.cfg.timeout_seconds);
    let mut child = host::launch(
        &exe,
        &attempt.0,
        store.cfg.memory_mb,
        store.cfg.timeout_seconds,
    )
    .map_err(|e| AttemptFailure::new("runner_error", format!("{e:#}")))?;
    loop {
        if stopped(stop) {
            return Err(AttemptFailure::code_only("stopped"));
        }
        if started.elapsed() >= timeout {
            return Err(AttemptFailure::new(
                "timeout",
                format!("Execution timed out after {}s.", store.cfg.timeout_seconds),
            ));
        }
        if let Some(api) = api {
            if renewed.elapsed() >= Duration::from_secs((job.lease_seconds / 3).min(15)) {
                renewed = Instant::now();
                api.renew(job)
                    .map_err(|_| AttemptFailure::code_only("lease_lost"))?;
            }
        }
        match child
            .try_wait()
            .map_err(|e| AttemptFailure::new("runner_error", format!("{e:#}")))?
        {
            Some(true) => break,
            Some(false) => {
                return Err(AttemptFailure::new(
                    "runner_error",
                    "Sandboxed CSV runner exited with a non-zero status.",
                ));
            }
            None => thread::sleep(Duration::from_millis(40)),
        }
    }
    drop(child);
    let (counts, bytes) = attempt
        .validate(&release.plan.output)
        .map_err(|e| AttemptFailure::new("validation_error", format!("{e:#}")))?;
    if stopped(stop) {
        return Err(AttemptFailure::code_only("stopped"));
    }
    if let Some(api) = api {
        api.renew(job)
            .map_err(|_| AttemptFailure::code_only("lease_lost"))?;
    }
    Journal::prepare(store, job, &release.plan.output, counts, &bytes)
        .map_err(|e| AttemptFailure::new("storage_error", format!("{e:#}")))
}


fn execute_db_bundled(
    store: &Store,
    job: &Claim,
    release: &release::Release,
    api: Option<&Control>,
    stop: &AtomicBool,
) -> Result<(), AttemptFailure> {
    if !store.cfg.allow_db {
        return Err(AttemptFailure::new(
            "unsupported",
            "Worker is not configured for db-v1 runs (allow_db is false).",
        ));
    }
    let attempt = staging::new_db_bundled_attempt(store, job, release)
        .map_err(|e| AttemptFailure::new("missing_connection", format!("{e:#}")))?;
    let (_, project) = policy::prepare_with_mode(&release.project, false)
        .map_err(|e| AttemptFailure::new("invalid_release", e))?;
    let workspace = Workspace::open_attempt(&attempt.0)
        .map_err(|e| AttemptFailure::new("storage_error", format!("{e:#}")))?;
    if stopped(stop) {
        return Err(AttemptFailure::code_only("stopped"));
    }
    if let Some(api) = api {
        api.renew(job)
            .map_err(|_| AttemptFailure::code_only("lease_lost"))?;
    }
    let cancel = CancelFlag::new();
    let timeout = Duration::from_secs(store.cfg.timeout_seconds);
    let lease_interval = Duration::from_secs((job.lease_seconds / 3).min(15));
    let started = Instant::now();
    let mut renewed = started;

    // Phase 1: preview (read-only + transform + schema check) before requesting commit permit.
    let preview_res = thread::scope(|scope| {
        let worker = scope.spawn(|| pipecraft_core::engine::run_project(&workspace, &project, false, &cancel));
        while !worker.is_finished() {
            if stopped(stop) {
                cancel.cancel();
                return Err(AttemptFailure::code_only("stopped"));
            }
            if started.elapsed() >= timeout {
                cancel.cancel();
                return Err(AttemptFailure::new(
                    "timeout",
                    format!("Execution timed out after {}s.", store.cfg.timeout_seconds),
                ));
            }
            if let Some(api) = api {
                if renewed.elapsed() >= lease_interval {
                    renewed = Instant::now();
                    if api.renew(job).is_err() {
                        cancel.cancel();
                        return Err(AttemptFailure::code_only("lease_lost"));
                    }
                }
            }
            thread::sleep(Duration::from_millis(40));
        }
        worker
            .join()
            .map_err(|_| AttemptFailure::new("runner_error", "Database execution worker panicked."))
    })?;
    if let Some(err) = preview_res.error {
        eprintln!("db-v1 preview failed: {err}");
        return Err(AttemptFailure::new("validation_error", err));
    }
    if stopped(stop) {
        return Err(AttemptFailure::code_only("stopped"));
    }
    if let Some(api) = api {
        api.permit(job)
            .map_err(|_| AttemptFailure::code_only("lease_lost"))?;
    }

    // Phase 2: commit write (just like running locally in PipeCraft Studio).
    // Once a commit permit is granted, never report `failed` back to the ledger.
    let run_res = pipecraft_core::engine::run_project(&workspace, &project, true, &cancel);
    if let Some(err) = run_res.error {
        eprintln!("db-v1 execution failed after permit: {err}");
        return Err(AttemptFailure::code_only("lease_lost"));
    }
    let receipt_path = store
        .root
        .join("journal")
        .join(format!("{}.receipt.json", job.run_id));
    let _ = save(
        &receipt_path,
        &serde_json::json!({
            "run_id": job.run_id,
            "digest": job.digest,
            "attempt": job.attempt,
            "db_writes": run_res.db_writes,
            "exported_files": run_res.exported_files,
            "elapsed_ms": run_res.elapsed_ms,
            "output": release.plan.output,
            "mode": "db_bundled",
        }),
        true,
    );
    if let Some(api) = api {
        api.finish(job, None)
            .map_err(|e| AttemptFailure::new("storage_error", format!("{e:#}")))?;
    }
    Ok(())
}

fn execute(store: &Store, job: &Claim, api: Option<&Control>, stop: &AtomicBool) -> Result<()> {
    job.validate()?;
    if journal::replay(store, job)? {
        return Ok(());
    }
    let release = match ensure_release(store, job, api) {
        Ok(r) => r,
        // Leave a pre-permit transport failure to bounded lease recovery on
        // this volume. Authorization and signature errors remain terminal.
        Err(e) if e.is::<crate::control::RegistryUnavailable>() => return Err(e),
        Err(e) => {
            if let Some(api) = api.filter(|_| !stopped(stop)) {
                let msg = format!("{e:#}");
                api.finish(job, Some(("invalid_release", Some(msg.as_str()))))
                    .context("failure acknowledgement unavailable")?;
            }
            bail!("attempt failed (invalid_release)");
        }
    };
    if release.plan.runtime == RUNTIME_DB && release.has_connections {
        return match execute_db_bundled(store, job, &release, api, stop) {
            Ok(()) => Ok(()),
            Err(err) => {
                if let Some(api) = api.filter(|_| !matches!(err.code, "lease_lost" | "stopped")) {
                    let _ = api.finish(job, Some((err.code, err.message.as_deref())));
                }
                bail!("attempt failed ({})", err.code)
            }
        };
    }
    let prepared = if release.plan.runtime == RUNTIME_DB {
        stage_db(store, job, &release, api, stop)
    } else {
        stage_csv(store, job, &release, api, stop)
    };
    match prepared {
        Ok(record) => record
            .commit(store, api, false)
            .context("publication pending reconciliation"),
        Err(err) => {
            if let Some(api) = api.filter(|_| !matches!(err.code, "lease_lost" | "stopped")) {
                api.finish(job, Some((err.code, err.message.as_deref())))
                    .context("failure acknowledgement unavailable")?;
            }
            bail!("attempt failed ({})", err.code)
        }
    }
}

pub fn local(store: &Store, run_id: String, digest: String, stop: &AtomicBool) -> Result<()> {
    ensure!(
        store.cfg.endpoint.is_none(),
        "local runs require an offline state directory"
    );
    let job = Claim {
        run_id,
        digest,
        binding: store.cfg.scope.binding.clone(),
        attempt: 1,
        lease_seconds: 60,
        runtime: None,
    };
    job.validate()?;
    let _lock = store.lock()?;
    // A successful offline recovery already verified and reported this run.
    if journal::recover(store, None)?.as_ref() == Some(&job) {
        return Ok(());
    }
    execute(store, &job, None, stop)
}

fn session(store: &Store, once: bool, stop: &AtomicBool) -> Result<()> {
    let api = Control::connect(store)?;
    journal::recover(store, Some(&api)).context("journal reconciliation required")?;
    while !stopped(stop) {
        let current = store.refresh()?;
        if let Some(job) = api.claim()? {
            execute(&current, &job, Some(&api), stop)?;
        } else if !once {
            wait(stop, current.cfg.poll_seconds);
        }
        if once {
            break;
        }
    }
    Ok(())
}

fn wait(stop: &AtomicBool, seconds: u64) {
    let until = Instant::now() + Duration::from_secs(seconds);
    while !stopped(stop) && Instant::now() < until {
        thread::sleep(Duration::from_millis(100));
    }
}

pub fn serve(path: &Path, once: bool, stop: &AtomicBool, service: bool) -> Result<()> {
    let store = Store::open(path)?;
    ensure!(
        store.cfg.endpoint.is_some(),
        "serve requires a control endpoint"
    );
    let _lock = store.lock()?;
    if service {
        host::check_service(&store)?;
        host::service_ready()?;
    }
    let mut backoff = 1;
    while !stopped(stop) {
        let start = Instant::now();
        match session(&store, once, stop) {
            Ok(()) => break,
            Err(e) if once => return Err(e),
            Err(_) if stopped(stop) => break,
            Err(e) => {
                // Print only supervisor-defined categories, never upstream or project data.
                eprintln!("agent session interrupted ({e}), retrying");
                if start.elapsed() > Duration::from_secs(60) {
                    backoff = 1;
                }
                wait(stop, backoff);
                backoff = (backoff * 2).min(30);
            }
        }
    }
    Ok(())
}
