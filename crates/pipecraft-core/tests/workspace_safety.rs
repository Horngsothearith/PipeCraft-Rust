#![cfg(any(windows, target_os = "linux"))]

use pipecraft_core::workspace::{
    atomic_write, check_name, open_empty, read_limited, rename_noreplace, require_local, Workspace,
};
use std::{
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Barrier},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!("pc-safety-{}-{id}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn exclusive_workspace_across_processes() {
    const PROBE: &str = "PIPECRAFT_TEST_LOCK_PROBE";
    if let Some(dir) = env::var_os(PROBE) {
        assert!(Workspace::open(Path::new(&dir)).is_err());
        return;
    }

    let scratch = Scratch::new();
    let lease = Workspace::open(&scratch.0).unwrap();
    let status = Command::new(env::current_exe().unwrap())
        .args(["--exact", "exclusive_workspace_across_processes"])
        .env(PROBE, &scratch.0)
        .status()
        .unwrap();
    assert!(status.success());
    drop(lease);
    Workspace::open(&scratch.0).unwrap();
}

#[test]
fn bounded_ordinary_files_only() {
    let scratch = Scratch::new();
    let file = scratch.0.join("data.csv");
    fs::write(&file, b"original").unwrap();
    assert_eq!(read_limited(&file, 8).unwrap(), b"original");
    assert!(read_limited(&file, 7).is_err());
    assert!(read_limited(&scratch.0, 100).is_err());
    assert!(require_local(Path::new("relative.csv")).is_err());
    assert!(require_local(&scratch.0.join("missing/../data.csv")).is_err());
    for bad in [
        "../file",
        r"..\file",
        "C:file",
        "x.csv:alternate",
        "NUL.csv",
        "LPT².csv",
    ] {
        assert!(check_name(bad).is_err());
    }
    assert!(open_empty(&file).is_err());
    let alias = scratch.0.join("alias.csv");
    fs::hard_link(&file, &alias).unwrap();
    assert!(read_limited(&alias, 8).is_err());
    assert!(read_limited(&file, 8).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"original");
    let empty = scratch.0.join("result.json");
    fs::File::create_new(&empty).unwrap();
    fs::hard_link(&empty, scratch.0.join("second.json")).unwrap();
    assert!(open_empty(&empty).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn linked_ancestors_devices_and_fifos_are_blocked() {
    use std::os::unix::{ffi::OsStrExt, fs::symlink};
    let scratch = Scratch::new();
    let folder = scratch.0.join("outside");
    let via = scratch.0.join("linked");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("file.csv"), b"x").unwrap();
    symlink(&folder, &via).unwrap();
    assert!(read_limited(&via.join("file.csv"), 1).is_err());
    assert!(Workspace::open(&via).is_err());
    assert!(!folder.join("Workspace").exists());
    let link = scratch.0.join("alias.csv");
    symlink(folder.join("file.csv"), &link).unwrap();
    assert!(read_limited(&link, 1).is_err());
    assert!(rename_noreplace(&link, &via.join("other.csv")).is_err());
    assert!(read_limited(Path::new("/dev/null"), 0).is_err());
    let fifo = scratch.0.join("pipe");
    let path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: the NUL-terminated path remains valid for the call.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    assert!(read_limited(&fifo, 1).is_err());
}

#[cfg(windows)]
#[test]
fn drive_and_stream_restrictions() {
    for path in [
        r"\\server\share\agent",
        r"\\?\C:\agent",
        r"C:\agent\input.csv:stream",
        r"\agent",
    ] {
        assert!(require_local(Path::new(path)).is_err());
    }
    let scratch = Scratch::new();
    let folder = scratch.0.join("outside");
    let via = scratch.0.join("linked");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("file.csv"), b"x").unwrap();
    match std::os::windows::fs::symlink_dir(&folder, &via) {
        Ok(()) => {
            assert!(read_limited(&via.join("file.csv"), 1).is_err());
            assert!(Workspace::open(&via).is_err());
            assert!(!folder.join("Workspace").exists());
        }
        // Creating symlinks needs Developer Mode or SeCreateSymbolicLinkPrivilege.
        Err(e) if e.raw_os_error() == Some(1314) => {}
        Err(e) => panic!("{e}"),
    }
}

#[test]
fn no_replace_has_one_winner_and_preserves_loser() {
    let scratch = Scratch::new();
    let staged = scratch.0.join("staged");
    fs::create_dir(&staged).unwrap();
    for i in 0..8 {
        let final_path = scratch.0.join(format!("{i}.csv"));
        let barrier = Arc::new(Barrier::new(2));
        let tasks = [0u8, 1u8].map(|id| {
            let source = staged.join(format!("{i}-{id}"));
            let dest = final_path.clone();
            let barrier = barrier.clone();
            thread::spawn(move || {
                fs::write(&source, [id]).unwrap();
                barrier.wait();
                let outcome = rename_noreplace(&source, &dest);
                if let Err(e) = &outcome {
                    assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
                    assert_eq!(fs::read(&source).unwrap(), [id]);
                } else {
                    assert!(!source.exists());
                }
                outcome.is_ok()
            })
        });
        let wins = tasks.map(|task| task.join().unwrap());
        assert_ne!(wins[0], wins[1]);
        assert_eq!(fs::read(&final_path).unwrap(), [u8::from(wins[1])]);
    }
}

#[test]
fn pin_snapshot_directory_without_merging_or_replacing() {
    let scratch = Scratch::new();
    let staged = scratch.0.join("pending");
    let published = scratch.0.join("snapshot");
    for value in [b"old", b"new"] {
        fs::create_dir(&staged).unwrap();
        fs::write(staged.join("file.csv"), value).unwrap();
        let result = rename_noreplace(&staged, &published);
        if value == b"old" {
            result.unwrap();
        } else {
            assert!(result.is_err());
            assert_eq!(fs::read(staged.join("file.csv")).unwrap(), b"new");
        }
        assert_eq!(fs::read(published.join("file.csv")).unwrap(), b"old");
    }
}

#[cfg(windows)]
#[test]
fn long_windows_attempt_paths() {
    let scratch = Scratch::new();
    let dir = scratch.0.join("a".repeat(96)).join("b".repeat(96));
    fs::create_dir_all(&dir).unwrap();
    let target = dir.join("portable-output-name.csv");
    atomic_write(&target, false, |f| Ok(f.write_all(b"data")?)).unwrap();
    assert_eq!(read_limited(&target, 4).unwrap(), b"data");
}

#[test]
fn atomic_write_preserves_previous_data_on_error() {
    let scratch = Scratch::new();
    let target = scratch.0.join("state");
    let write = |contents: &[u8], overwrite| {
        atomic_write(&target, overwrite, |f| Ok(f.write_all(contents)?))
    };
    write(b"first", false).unwrap();
    assert!(write(b"second", false).is_err());
    assert!(atomic_write(&target, true, |file| {
        file.write_all(b"partial")?;
        Err(io::Error::other("injected failure").into())
    })
    .is_err());
    assert_eq!(fs::read(&target).unwrap(), b"first");
    write(b"second", true).unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"second");
    assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 1);
}
