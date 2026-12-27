//! Native service entry points and a single-use, OS-confined runner.
use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, OnceLock,
};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
#[path = "host/linux.rs"]
mod platform;
#[cfg(windows)]
#[path = "host/windows.rs"]
mod platform;

#[path = "host/preflight.rs"]
mod preflight;
#[cfg(windows)]
pub(crate) use platform::limit_service;
pub use preflight::check_service;

pub fn service_ready() -> io::Result<()> {
    platform::service_ready()
}

#[cfg(not(all(target_arch = "x86_64", any(windows, target_os = "linux"))))]
compile_error!("The agent requires x86-64 Windows or Linux");

type Callback = Box<dyn FnOnce(Arc<AtomicBool>) -> io::Result<()> + Send>;
static STOP: OnceLock<Arc<AtomicBool>> = OnceLock::new();

fn request_stop() {
    if let Some(stop) = STOP.get() {
        stop.store(true, Ordering::Release);
    }
}

pub fn serve(
    service: bool,
    callback: impl FnOnce(Arc<AtomicBool>) -> io::Result<()> + Send + 'static,
) -> io::Result<()> {
    // Only one service event loop per process. Handlers never access freed memory.
    STOP.set(Arc::new(AtomicBool::new(false)))
        .map_err(|_| io::Error::from(io::ErrorKind::AlreadyExists))?;
    platform::serve(service, Box::new(callback))
}

pub struct Child {
    inner: platform::Process,
    #[cfg(windows)]
    _ancestors: Vec<File>,
    started: Instant,
    timeout: Duration,
}

impl Child {
    pub fn try_wait(&mut self) -> io::Result<Option<bool>> {
        let status = self.inner.try_wait()?;
        if status.is_none() && self.started.elapsed() >= self.timeout {
            self.inner.terminate()?;
            return Ok(Some(false));
        }
        Ok(status)
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.inner.terminate();
    }
}

fn require_plain(path: &Path, directory: bool) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if (if directory {
        !meta.is_dir()
    } else {
        !meta.is_file()
    }) || !platform::plain(path, &meta)?
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "runner path must be a local, unlinked file or directory",
        ));
    }
    Ok(())
}

pub fn launch(exe: &Path, attempt: &Path, memory_mb: u64, timeout_secs: u64) -> io::Result<Child> {
    if !exe.is_absolute() || !attempt.is_absolute() || memory_mb == 0 || timeout_secs == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for path in [exe, attempt] {
        pipecraft_core::workspace::require_local(path)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    }
    #[cfg(windows)]
    let ancestors = platform::pin(attempt)?;
    let memory = memory_mb
        .checked_mul(1024 * 1024)
        .ok_or(io::ErrorKind::InvalidInput)?;
    // Cargo installs hard-linked executables. Validate the trusted program
    // separately from the untrusted attempt tree.
    if !fs::symlink_metadata(exe)?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    require_plain(attempt, true)?;
    require_plain(&attempt.join("project.flow.json"), false)?;
    let ws = attempt.join("Workspace");
    require_plain(&ws, true)?;
    require_plain(&ws.join("Input"), true)?;
    for entry in fs::read_dir(ws.join("Input"))? {
        require_plain(&entry?.path(), false)?;
    }
    // A stale or partly used attempt cannot be relaunched. The supervisor
    // creates a new, private directory for every attempt.
    for dir in ["Output", "Contexts", "Projects"] {
        fs::create_dir(ws.join(dir))?;
    }
    File::create_new(ws.join(".session"))?;
    File::create_new(attempt.join("result.json"))?;
    Ok(Child {
        inner: platform::spawn(exe, attempt, memory, timeout_secs)?,
        #[cfg(windows)]
        _ancestors: ancestors,
        started: Instant::now(),
        timeout: Duration::from_secs(timeout_secs),
    })
}
fn build_db_env(allowed_env: &[String]) -> Vec<(String, std::ffi::OsString)> {
    let mut keys: Vec<String> = vec![
        "PATH".into(),
        "PGSSLROOTCERT".into(),
        "ODBCINI".into(),
        "ODBCSYSINI".into(),
        "ODBCINSTINI".into(),
        "PIPECRAFT_PRODUCTION".into(),
    ];
    #[cfg(target_os = "linux")]
    keys.extend(["LD_LIBRARY_PATH", "HOME", "TMPDIR"].into_iter().map(String::from));
    #[cfg(windows)]
    keys.extend(["SystemRoot", "windir", "TEMP", "TMP"].into_iter().map(String::from));

    let same_key = |a: &str, b: &str| {
        #[cfg(windows)]
        {
            a.eq_ignore_ascii_case(b)
        }
        #[cfg(not(windows))]
        {
            a == b
        }
    };

    for raw in allowed_env {
        let name = raw.trim();
        if name.is_empty()
            || name.contains(['=', '\0'])
            || same_key(name, "RAYON_NUM_THREADS")
            || keys.iter().any(|k| same_key(k, name))
        {
            continue;
        }
        keys.push(name.to_owned());
    }

    let mut out = Vec::new();
    for key in keys {
        if let Some(value) = std::env::var_os(&key) {
            out.push((key, value));
        }
    }
    out.push(("RAYON_NUM_THREADS".to_owned(), std::ffi::OsString::from("2")));
    out
}

pub fn launch_db(
    exe: &Path,
    attempt: &Path,
    args: &[std::ffi::OsString],
    allowed_env: &[String],
    memory_mb: u64,
    timeout_secs: u64,
) -> io::Result<Child> {
    if !exe.is_absolute() || !attempt.is_absolute() || memory_mb == 0 || timeout_secs == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for path in [exe, attempt] {
        pipecraft_core::workspace::require_local(path)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    }
    #[cfg(windows)]
    let ancestors = platform::pin(attempt)?;
    if !fs::symlink_metadata(exe)?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    require_plain(attempt, true)?;
    let env = build_db_env(allowed_env);
    Ok(Child {
        inner: platform::spawn_db(exe, attempt, args, &env, memory_mb, timeout_secs)?,
        #[cfg(windows)]
        _ancestors: ancestors,
        started: Instant::now(),
        timeout: Duration::from_secs(timeout_secs),
    })
}

#[cfg(test)]
#[path = "host/tests.rs"]
mod tests;
