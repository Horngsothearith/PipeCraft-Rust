//! Unprivileged Linux runner. Landlock restricts files, seccomp restricts
//! system calls, and rlimits cap the single process including all its threads.
use super::*;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

extern "C" fn stop(_: libc::c_int) {
    // STOP is initialized before sigaction. Only atomic operations here.
    request_stop();
}

pub(super) fn serve(service: bool, callback: Callback) -> io::Result<()> {
    if service {
        // SAFETY: service startup runs before worker threads. No lookup can
        // invalidate getpwnam's borrowed record during this identity check.
        unsafe {
            let user = libc::getpwnam(c"pipecraft-agent".as_ptr());
            if user.is_null()
                || libc::geteuid() == 0
                || libc::geteuid() != (*user).pw_uid
                || libc::getegid() != (*user).pw_gid
                || libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
    }
    // SAFETY: valid initialized sigaction with a static signal handler.
    unsafe {
        let mut action = std::mem::zeroed::<libc::sigaction>();
        action.sa_sigaction = stop as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut action.sa_mask);
        for sig in [libc::SIGTERM, libc::SIGINT] {
            checked(libc::sigaction(sig, &action, std::ptr::null_mut()) as _)?;
        }
    }
    let result = callback(STOP.get().unwrap().clone());
    if service {
        let _ = notify(b"STOPPING=1");
    }
    result
}

fn notify(message: &[u8]) -> io::Result<()> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let socket = std::env::var_os("NOTIFY_SOCKET").ok_or(io::ErrorKind::NotConnected)?;
    let addr = match socket.as_bytes() {
        [b'@', name @ ..] if !name.is_empty() => SocketAddr::from_abstract_name(name)?,
        [b'/', ..] => SocketAddr::from_pathname(&socket)?,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let client = UnixDatagram::unbound()?;
    client.set_write_timeout(Some(Duration::from_secs(2)))?;
    client.send_to_addr(message, &addr)?;
    Ok(())
}

pub(super) fn service_ready() -> io::Result<()> {
    notify(b"READY=1\nSTATUS=Local checks passed. Connecting to control.")
}

pub(super) fn plain(_: &Path, meta: &fs::Metadata) -> io::Result<bool> {
    Ok(meta.is_dir() || meta.nlink() == 1)
}

pub(super) struct Process(std::process::Child);

impl Process {
    pub(super) fn try_wait(&mut self) -> io::Result<Option<bool>> {
        self.0.try_wait().map(|v| v.map(|status| status.success()))
    }

    pub(super) fn terminate(&mut self) -> io::Result<()> {
        if self.0.try_wait()?.is_none() {
            // No fork or process clone is permitted. Terminate the entire
            // group before reaping the leader so its pid cannot be reused.
            let pid = self.0.id() as libc::pid_t;
            if unsafe { libc::kill(-pid, libc::SIGKILL) } < 0 {
                self.0.kill()?;
            }
            self.0.wait()?;
        }
        Ok(())
    }
}

fn checked(value: libc::c_long) -> io::Result<libc::c_long> {
    if value < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(value)
    }
}

// Linux UAPI <linux/landlock.h>. Pass only the filesystem field of
// landlock_ruleset_attr (8 bytes), supported by every ABI since v1.
const EXECUTE: u64 = 1;
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const REMOVE_FILE: u64 = 1 << 5;
const MAKE_REG: u64 = 1 << 8;
const TRUNCATE: u64 = 1 << 14;

#[repr(C, packed)]
struct PathRule {
    allowed_access: u64,
    parent_fd: i32,
}

fn allow(rules: &OwnedFd, path: &Path, allowed_access: u64) -> io::Result<()> {
    let fd = File::options()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(path)?;
    let rule = PathRule {
        allowed_access,
        parent_fd: fd.as_raw_fd(),
    };
    // SAFETY: the kernel copies the packed path rule and references a live fd.
    checked(unsafe { libc::syscall(libc::SYS_landlock_add_rule, rules.as_raw_fd(), 1, &rule, 0) })?;
    Ok(())
}

fn filesystem(exe: &Path, attempt: &Path) -> io::Result<OwnedFd> {
    // SAFETY: a null attribute pointer and VERSION flag query the kernel ABI.
    let version = checked(unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0_usize,
            1,
        )
    })?;
    let handled: u64 = match version {
        1 => (1 << 13) - 1,
        2 => (1 << 14) - 1,     // REFER
        3 | 4 => (1 << 15) - 1, // TRUNCATE
        5.. => (1 << 16) - 1,   // IOCTL_DEV
        _ => return Err(io::ErrorKind::Unsupported.into()),
    };
    // SAFETY: successful creation returns a new owned ruleset descriptor.
    let fd = checked(unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &handled,
            std::mem::size_of_val(&handled),
            0,
        )
    })?;
    let rules = unsafe { OwnedFd::from_raw_fd(fd as _) };
    allow(&rules, exe, READ_FILE | EXECUTE)?;
    for path in [
        "/lib",
        "/lib64",
        "/usr/lib",
        "/usr/lib64",
        "/etc/ld.so.cache",
    ] {
        let p = Path::new(path);
        if p.try_exists()? {
            allow(&rules, p, READ_FILE)?;
        }
    }
    for loader in ["/lib64/ld-linux-x86-64.so.2", "/lib/ld-musl-x86_64.so.1"] {
        let p = Path::new(loader);
        if p.try_exists()? {
            allow(&rules, p, READ_FILE | EXECUTE)?;
        }
    }
    let ws = attempt.join("Workspace");
    let write = WRITE_FILE | (TRUNCATE & handled);
    allow(&rules, attempt, READ_FILE | READ_DIR)?;
    allow(&rules, &ws.join("Output"), write | REMOVE_FILE | MAKE_REG)?;
    allow(&rules, &ws.join(".session"), write)?;
    allow(&rules, &attempt.join("result.json"), write)?;
    Ok(rules)
}

// Classic BPF operating on struct seccomp_data. The default-deny list
// prevents socket creation, io_uring, process control, and path-based
// metadata changes that older Landlock ABIs do not mediate.
fn syscalls() -> Vec<libc::sock_filter> {
    use libc::*;
    let op = |code: u16, k: u32, jt: u8, jf: u8| sock_filter { code, jt, jf, k };
    let load = |offset| op(0x20, offset, 0, 0); // BPF_LD | BPF_W | BPF_ABS
    let eq = |n: c_long, yes, no| op(0x15, n as u32, yes, no);
    let has = |bits: i32, yes, no| op(0x45, bits as u32, yes, no);
    let ret = |value| op(0x06, value, 0, 0);
    let allow = ret(SECCOMP_RET_ALLOW);
    let deny = ret(SECCOMP_RET_ERRNO | EPERM as u32);
    let mut code = vec![
        load(4),
        eq(0xc000003e, 1, 0),
        ret(SECCOMP_RET_KILL_PROCESS), // AUDIT_ARCH_X86_64
        load(0),
        // glibc falls back to clone when clone3 isn't available. Allow
        // threads only. The clone3 flags pointer cannot be checked in BPF.
        eq(SYS_clone3, 0, 1),
        ret(SECCOMP_RET_ERRNO | ENOSYS as u32),
        eq(SYS_clone, 0, 4),
        load(16),
        has(CLONE_THREAD, 0, 1),
        allow,
        deny,
        // glibc uses prlimit64(0, resource, NULL, out) for getrlimit.
        // Never permit adjusting limits on a same-UID supervisor.
        eq(SYS_prlimit64, 0, 8),
        load(16),
        eq(0, 0, 5),
        load(32),
        eq(0, 0, 3),
        load(36),
        eq(0, 0, 1),
        allow,
        deny,
    ];
    for (call, flags) in [(SYS_open, 24), (SYS_openat, 32)] {
        // Before Landlock ABI 3 even O_RDONLY could truncate a file.
        code.extend([
            eq(call, 0, 7),
            load(flags),
            has(O_TRUNC, 0, 4),
            op(0x54, O_ACCMODE as u32, 0, 0), // BPF_ALU | BPF_AND
            eq(O_WRONLY as _, 2, 0),
            eq(O_RDWR as _, 1, 0),
            deny,
            allow,
        ]);
    }
    for call in [
        SYS_execve,
        SYS_exit,
        SYS_exit_group,
        SYS_arch_prctl,
        SYS_set_tid_address,
        SYS_set_robust_list,
        SYS_rseq,
        SYS_futex,
        SYS_sched_getaffinity,
        SYS_sched_yield,
        SYS_getpid,
        SYS_gettid,
        SYS_getppid,
        SYS_getuid,
        SYS_getgid,
        SYS_geteuid,
        SYS_getegid,
        SYS_getrandom,
        SYS_uname,
        SYS_getcpu,
        SYS_getrusage,
        SYS_getrlimit,
        SYS_clock_gettime,
        SYS_clock_nanosleep,
        SYS_nanosleep,
        SYS_gettimeofday,
        SYS_rt_sigaction,
        SYS_rt_sigprocmask,
        SYS_rt_sigreturn,
        SYS_sigaltstack,
        SYS_brk,
        SYS_mmap,
        SYS_mremap,
        SYS_munmap,
        SYS_mprotect,
        SYS_madvise,
        SYS_read,
        SYS_write,
        SYS_readv,
        SYS_writev,
        SYS_pread64,
        SYS_pwrite64,
        SYS_lseek,
        SYS_fstat,
        SYS_stat,
        SYS_lstat,
        SYS_newfstatat,
        SYS_statx,
        SYS_getdents64,
        SYS_close,
        SYS_fcntl,
        SYS_flock,
        SYS_fsync,
        SYS_fdatasync,
        SYS_ftruncate,
        SYS_access,
        SYS_faccessat,
        SYS_faccessat2,
        SYS_getcwd,
        SYS_readlink,
        SYS_readlinkat,
        SYS_rename,
        SYS_renameat,
        SYS_renameat2,
        SYS_unlink,
        SYS_unlinkat,
        SYS_poll,
        SYS_ppoll,
        SYS_dup,
        SYS_dup2,
        SYS_dup3,
    ] {
        code.extend([eq(call, 0, 1), allow]);
    }
    code.push(deny);
    code
}

pub(super) fn spawn(exe: &Path, attempt: &Path, memory: u64, timeout: u64) -> io::Result<Process> {
    let rules = filesystem(exe, attempt)
        .map_err(|e| io::Error::other(format!("cannot enforce Landlock sandbox: {e}")))?;
    let mut filter = syscalls();
    let parent = std::process::id() as libc::pid_t;
    let mut command = Command::new(exe);
    command
        .arg(attempt)
        .current_dir(attempt)
        .env_clear()
        .env("RAYON_NUM_THREADS", "2")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    // SAFETY: after fork only direct syscalls and simple stack operations.
    // All heap-backed state is prepared by the supervisor before spawning.
    unsafe {
        command.pre_exec(move || {
            checked(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) as _)?;
            if libc::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            checked(libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ))?;
            for (resource, max) in [
                (libc::RLIMIT_AS, memory),
                // CPU time is aggregate across the main thread and both workers.
                (libc::RLIMIT_CPU, timeout.saturating_mul(3)),
                (libc::RLIMIT_FSIZE, 64 * 1024 * 1024),
                (libc::RLIMIT_CORE, 0),
                (libc::RLIMIT_NOFILE, 128),
            ] {
                let limit = libc::rlimit {
                    rlim_cur: max,
                    rlim_max: max,
                };
                checked(libc::setrlimit(resource, &limit) as _)?;
            }
            checked(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) as _)?;
            checked(libc::syscall(
                libc::SYS_landlock_restrict_self,
                rules.as_raw_fd(),
                0,
            ))?;
            let program = libc::sock_fprog {
                len: filter.len() as u16,
                filter: filter.as_mut_ptr(),
            };
            checked(libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &program,
                0,
                0,
            ) as _)?;
            Ok(())
        });
    }
    command.spawn().map(Process)
}

pub(super) fn spawn_db(
    exe: &Path,
    attempt: &Path,
    args: &[std::ffi::OsString],
    env: &[(String, std::ffi::OsString)],
    _memory_mb: u64,
    timeout: u64,
) -> io::Result<Process> {
    let parent = std::process::id() as libc::pid_t;
    let mut command = Command::new(exe);
    command
        .args(args)
        .current_dir(attempt)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_os_str())))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    // SAFETY: after fork only direct syscalls and simple stack operations.
    // Do not clamp RLIMIT_AS tightly because unixODBC/libpq/OpenSSL map large virtual arenas.
    unsafe {
        command.pre_exec(move || {
            checked(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) as _)?;
            if libc::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            checked(libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ))?;
            for (resource, max) in [
                (libc::RLIMIT_CORE, 0),
                (libc::RLIMIT_CPU, timeout.saturating_mul(3)),
                (libc::RLIMIT_NOFILE, 256),
            ] {
                let limit = libc::rlimit {
                    rlim_cur: max,
                    rlim_max: max,
                };
                checked(libc::setrlimit(resource, &limit) as _)?;
            }
            checked(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) as _)?;
            Ok(())
        });
    }
    command.spawn().map(Process)
}
