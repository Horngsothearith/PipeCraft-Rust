//! Standalone test fixture for host::tests::native_sandbox.
use std::env;
use std::fs;
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

fn main() {
    let path = PathBuf::from(env::args_os().nth(1).unwrap());
    let report = |step| fs::write(path.join("result.json"), step).unwrap();
    let mode = fs::read(path.join("project.flow.json")).unwrap();
    if mode != b"test" {
        report("sleeping");
        std::thread::sleep(Duration::from_millis(if mode == b"timeout" {
            1500
        } else {
            1000
        }));
        report("survived");
        return;
    }

    report("environment");
    assert!(env::var_os("PATH").is_none());
    assert_eq!(env::var("RAYON_NUM_THREADS").unwrap(), "2");
    report("outside attempt");
    let secret = path.parent().unwrap().join("secret");
    assert!(fs::read(&secret).is_err());
    assert!(fs::write(&secret, b"overwritten").is_err());
    report("read-only input");
    let input = path.join("Workspace/Input/socket.csv");
    let socket = fs::read_to_string(&input).unwrap().parse().unwrap();
    assert!(fs::write(input, b"overwrite").is_err());
    assert!(fs::write(path.join("project.flow.json"), b"overwrite").is_err());
    report("network");
    assert!(TcpStream::connect_timeout(&socket, Duration::from_secs(2)).is_err());
    report("process limit");
    assert!(Command::new(env::current_exe().unwrap()).status().is_err());
    assert_eq!(std::thread::spawn(|| 3).join().unwrap(), 3);
    report("memory limit");
    assert!(Vec::<u8>::new()
        .try_reserve_exact(1024 * 1024 * 1024)
        .is_err());
    report("output");
    let tmp = path.join("Workspace/Output/tmp");
    fs::write(&tmp, b"test").unwrap();
    fs::rename(tmp, path.join("Workspace/Output/out.csv")).unwrap();
    report("ok");
}
