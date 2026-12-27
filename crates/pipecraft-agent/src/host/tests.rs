use super::*;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Scratch {
    fn new() -> Self {
        use std::hash::{BuildHasher, RandomState};
        let suffix = RandomState::new().hash_one(std::process::id());
        let path = std::env::temp_dir().join(format!("PipeCraft 試験 {suffix:016x}"));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn attempt(&self, mode: &str) -> PathBuf {
        let path = self.0.join(mode);
        fs::create_dir_all(path.join("Workspace/Input")).unwrap();
        fs::write(path.join("project.flow.json"), mode).unwrap();
        path
    }
}

#[test]
fn stale_and_linked_staging_is_rejected_before_launch() {
    let temp = Scratch::new();
    let exe = std::env::current_exe().unwrap();
    let stale = temp.attempt("stale");
    fs::write(stale.join("result.json"), b"old").unwrap();
    assert!(launch(&exe, &stale, 128, 1).is_err());
    assert_eq!(fs::read(stale.join("result.json")).unwrap(), b"old");
    let linked = temp.attempt("linked");
    fs::hard_link(
        stale.join("result.json"),
        linked.join("Workspace/Input/link.csv"),
    )
    .unwrap();
    assert!(launch(&exe, &linked, 128, 1).is_err());
    assert!(!linked.join("result.json").exists());
}

fn wait_for_exit(child: &mut Child) -> bool {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(success) = child.try_wait().unwrap() {
            return success;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
}

// Compile a tiny test worker as a separate program. Production builds never
// include a diagnostics command or an option to launch arbitrary executables.
#[test]
#[ignore = "requires a native Rust linker and an OS with the runner sandbox enabled"]
fn native_sandbox() {
    let temp = Scratch::new();
    let source = temp.0.join("probe.rs");
    fs::write(&source, include_str!("probe.rs")).unwrap();
    let exe = temp
        .0
        .join(format!("probe{}", std::env::consts::EXE_SUFFIX));
    let mut compiler = Command::new("rustc");
    #[cfg(all(windows, target_env = "gnu"))]
    if let Some(linker) = std::env::var_os("CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER") {
        compiler
            .arg("-C")
            .arg(format!("linker={}", linker.to_string_lossy()));
    }
    assert!(compiler
        .arg("--edition=2021")
        .arg(&source)
        .arg("-o")
        .arg(&exe)
        .status()
        .unwrap()
        .success());

    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let attempt = temp.attempt("test");
    let secret = temp.0.join("secret");
    fs::write(&secret, "private").unwrap();
    let input = attempt.join("Workspace/Input/socket.csv");
    fs::write(&input, server.local_addr().unwrap().to_string()).unwrap();
    let mut child = launch(&exe, &attempt, 128, 10).unwrap();
    let success = wait_for_exit(&mut child);
    drop(child);
    let status = fs::read_to_string(attempt.join("result.json")).unwrap();
    assert!(success, "probe stopped during {status:?}");
    assert_eq!(status, "ok");
    assert_eq!(fs::read(&secret).unwrap(), b"private");
    assert_eq!(
        fs::read_to_string(&input).unwrap(),
        server.local_addr().unwrap().to_string()
    );
    assert_eq!(
        fs::read(attempt.join("Workspace/Output/out.csv")).unwrap(),
        b"test"
    );
    assert!(!attempt.join(".runner.exe").exists());

    let slow = temp.attempt("timeout");
    let mut child = launch(&exe, &slow, 128, 1).unwrap();
    assert!(!wait_for_exit(&mut child));
    drop(child);
    assert_eq!(fs::read(slow.join("result.json")).unwrap(), b"sleeping");

    let cancel = temp.attempt("cancel");
    let child = launch(&exe, &cancel, 128, 10).unwrap();
    let until = Instant::now() + Duration::from_secs(8);
    while fs::read(cancel.join("result.json")).unwrap_or_default() != b"sleeping" {
        assert!(Instant::now() < until, "child never became ready");
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(child);
    std::thread::sleep(Duration::from_millis(1200));
    for path in [slow, cancel] {
        assert_eq!(fs::read(path.join("result.json")).unwrap(), b"sleeping");
        assert!(!path.join(".runner.exe").exists());
    }
}
