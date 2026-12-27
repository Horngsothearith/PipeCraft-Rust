//! Windows Service Control Manager and per-run AppContainer/Job Object.
use super::*;
use std::ffi::{c_void, OsStr};
use std::mem::{size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, Isolation::*, *},
    Storage::FileSystem::*,
    System::{Console::*, JobObjects::*, Services::*, Threading::*},
};

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn checked_code(code: u32) -> io::Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

fn push_quoted_arg(out: &mut Vec<u16>, arg: &OsStr) {
    out.push(b'"' as u16);
    let mut backslashes = 0usize;
    for unit in arg.encode_wide() {
        if unit == b'\\' as u16 {
            backslashes += 1;
            out.push(unit);
        } else if unit == b'"' as u16 {
            for _ in 0..backslashes {
                out.push(b'\\' as u16);
            }
            backslashes = 0;
            out.push(b'\\' as u16);
            out.push(b'"' as u16);
        } else {
            backslashes = 0;
            out.push(unit);
        }
    }
    for _ in 0..backslashes {
        out.push(b'\\' as u16);
    }
    out.push(b'"' as u16);
}

fn push_env_entry(out: &mut Vec<u16>, key: &str, value: &OsStr) {
    out.extend(key.encode_utf16());
    out.push(b'=' as u16);
    out.extend(value.encode_wide());
    out.push(0);
}

fn build_env_block(attempt: &OsStr, root: &OsStr) -> Vec<u16> {
    let mut env = Vec::new();
    push_env_entry(&mut env, "APPDATA", attempt);
    push_env_entry(&mut env, "LOCALAPPDATA", attempt);
    push_env_entry(&mut env, "RAYON_NUM_THREADS", OsStr::new("2"));
    push_env_entry(&mut env, "SystemRoot", root);
    push_env_entry(&mut env, "TEMP", attempt);
    push_env_entry(&mut env, "TMP", attempt);
    push_env_entry(&mut env, "USERPROFILE", attempt);
    push_env_entry(&mut env, "windir", root);
    env.push(0);
    env
}

unsafe extern "system" fn console(event: u32) -> i32 {
    if matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        request_stop();
        1
    } else {
        0
    }
}

const NAME: *const u16 = windows_sys::core::w!("PipeCraftAgent");
static CALLBACK: Mutex<Option<Callback>> = Mutex::new(None);
static RESULT: Mutex<Option<io::Result<()>>> = Mutex::new(None);
// Serialize transitions so a late STOP never overrides SERVICE_STOPPED.
static SERVICE: Mutex<usize> = Mutex::new(0);

fn check_service_identity() -> io::Result<()> {
    // Compare the token user SID, not membership of a service group.
    // SAFETY: buffers are aligned and include space for the maximum-length
    // SID. Both SID pointers stay valid until EqualSid returns.
    unsafe {
        let mut raw = null_mut();
        check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw))?;
        let token = OwnedHandle::from_raw_handle(raw);
        let mut user = [0u64; 32];
        let mut size = 0;
        check(GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            user.as_mut_ptr().cast(),
            size_of_val(&user) as u32,
            &mut size,
        ))?;
        let mut expected = [0u64; 16];
        let mut expected_len = size_of_val(&expected) as u32;
        let mut domain = [0u16; 256];
        let mut domain_len = domain.len() as u32;
        let mut kind = 0;
        check(LookupAccountNameW(
            null(),
            windows_sys::core::w!("NT SERVICE\\PipeCraftAgent"),
            expected.as_mut_ptr().cast(),
            &mut expected_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        ))?;
        let user = &*user.as_ptr().cast::<TOKEN_USER>();
        if EqualSid(user.User.Sid, expected.as_mut_ptr().cast()) == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}

// The DB adapter runs in the supervisor. Bound the whole service, including
// its nested one-process CSV job. The service itself must outlive handle close
// to report SERVICE_STOPPED, so kill-on-close belongs to the runner job only.
pub(crate) fn limit_service() -> io::Result<OwnedHandle> {
    // SAFETY: the owned handle and input buffers live across both calls.
    unsafe {
        let raw = CreateJobObjectW(null(), null());
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = OwnedHandle::from_raw_handle(raw);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        limits.BasicLimitInformation.ActiveProcessLimit = 2;
        limits.JobMemoryLimit = 2 * 1024 * 1024 * 1024;
        check(SetInformationJobObject(
            raw,
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of_val(&limits) as u32,
        ))?;
        let cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
            ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
            Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 { CpuRate: 5000 },
        };
        check(SetInformationJobObject(
            raw,
            JobObjectCpuRateControlInformation,
            (&cpu as *const JOBOBJECT_CPU_RATE_CONTROL_INFORMATION).cast(),
            size_of_val(&cpu) as u32,
        ))?;
        check(AssignProcessToJobObject(raw, GetCurrentProcess()))?;
        Ok(job)
    }
}

pub(super) fn service_ready() -> io::Result<()> {
    let handle = SERVICE.lock().unwrap();
    if *handle == 0 {
        return Err(io::ErrorKind::NotConnected.into());
    }
    status(*handle, SERVICE_RUNNING, 0)
}

fn status(handle: usize, state: u32, exit: u32) -> io::Result<()> {
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let value = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: exit,
        dwCheckPoint: u32::from(pending),
        dwWaitHint: match state {
            SERVICE_START_PENDING => 30_000,
            SERVICE_STOP_PENDING => 90_000,
            _ => 0,
        },
        ..Default::default()
    };
    // SAFETY: handle belongs to the active service and value lives through the call.
    check(unsafe { SetServiceStatus(handle as SERVICE_STATUS_HANDLE, &value) })
}

unsafe extern "system" fn control(event: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match event {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN | SERVICE_CONTROL_PRESHUTDOWN => {
            let current = SERVICE.lock().unwrap();
            if *current != 0 {
                request_stop();
                let _ = status(*current, SERVICE_STOP_PENDING, 0);
            }
        }
        SERVICE_CONTROL_INTERROGATE => (),
        _ => return ERROR_CALL_NOT_IMPLEMENTED,
    }
    ERROR_SUCCESS
}

unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    // SAFETY: the static name, function, and shared state outlive the dispatcher.
    let handle = unsafe { RegisterServiceCtrlHandlerExW(NAME, Some(control), null()) } as usize;
    if handle == 0 {
        *RESULT.lock().unwrap() = Some(Err(io::Error::last_os_error()));
        return;
    }
    let run = || -> io::Result<()> {
        {
            let mut current = SERVICE.lock().unwrap();
            *current = handle;
            status(handle, SERVICE_START_PENDING, 0)?;
        }
        check_service_identity()?;
        let _job = limit_service()?;
        let callback = CALLBACK
            .lock()
            .unwrap()
            .take()
            .ok_or(io::ErrorKind::InvalidInput)?;
        callback(STOP.get().unwrap().clone())
    };
    let result = std::panic::catch_unwind(run)
        .unwrap_or_else(|_| Err(io::Error::other("agent service panicked")));
    let exit = if result.is_err() {
        ERROR_EXCEPTION_IN_SERVICE
    } else {
        ERROR_SUCCESS
    };
    *RESULT.lock().unwrap() = Some(result);
    let mut current = SERVICE.lock().unwrap();
    *current = 0;
    let _ = status(handle, SERVICE_STOPPED, exit);
}

pub(super) fn serve(service: bool, callback: Callback) -> io::Result<()> {
    if !service {
        // SAFETY: the handler has a static lifetime and only sets a stop flag.
        check(unsafe { SetConsoleCtrlHandler(Some(console), 1) })?;
        let result = callback(STOP.get().unwrap().clone());
        unsafe { SetConsoleCtrlHandler(Some(console), 0) };
        return result;
    }
    *CALLBACK.lock().unwrap() = Some(callback);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: NAME.cast_mut(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the null-terminated dispatch table lives until the service stops.
    check(unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) })?;
    RESULT
        .lock()
        .unwrap()
        .take()
        .ok_or_else(|| io::Error::other("SCM did not start PipeCraftAgent"))?
}

pub(super) fn plain(path: &Path, meta: &fs::Metadata) -> io::Result<bool> {
    if meta.file_attributes() & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE) != 0 {
        return Ok(false);
    }
    if meta.is_dir() {
        return Ok(true);
    }
    let file = File::open(path)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: this file and info buffer remain live until the call returns.
    check(unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) })?;
    Ok(info.nNumberOfLinks == 1)
}

// AppContainer cannot open handles above its attempt. Hold those directories
// without delete sharing in the supervisor for the whole child lifetime.
pub(super) fn pin(attempt: &Path) -> io::Result<Vec<File>> {
    use std::os::windows::fs::OpenOptionsExt;
    let mut dir = PathBuf::new();
    let mut pins = Vec::new();
    for component in attempt.components() {
        dir.push(component);
        if !matches!(component, std::path::Component::Normal(_)) {
            continue;
        }
        let file = File::options()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(&dir)?;
        let meta = file.metadata()?;
        if !meta.is_dir() || !plain(&dir, &meta)? {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        pins.push(file);
    }
    Ok(pins)
}

// Memory owned by the Windows ACL APIs.
struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

struct Sandbox(PSID, Vec<u16>);
impl Drop for Sandbox {
    fn drop(&mut self) {
        unsafe {
            FreeSid(self.0);
            DeleteAppContainerProfile(self.1.as_ptr())
        };
    }
}

impl Sandbox {
    fn new() -> io::Result<Self> {
        use std::hash::{BuildHasher, RandomState};
        // The Windows loader requires a registered profile. A fresh
        // capability-free one per launch is deleted after process exit.
        let nonce = RandomState::new().hash_one(std::process::id());
        let name = wide(format!("PipeCraft.Runner.{nonce:016x}"));
        let mut sid = null_mut();
        // SAFETY: Windows allocates the returned SID, released by Drop.
        let hr = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                name.as_ptr(),
                name.as_ptr(),
                null(),
                0,
                &mut sid,
            )
        };
        if hr < 0 {
            return Err(io::Error::from_raw_os_error(hr));
        }
        Ok(Self(sid, name))
    }

    fn grant(&self, path: &Path, access: u32, inherit: bool) -> io::Result<()> {
        let path = wide(path);
        let mut old = null_mut();
        let mut descriptor = null_mut();
        // SAFETY: old points inside descriptor. Windows allocates the new
        // ACL and both descriptors, each freed once after the final API use.
        unsafe {
            checked_code(GetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut old,
                null_mut(),
                &mut descriptor,
            ))?;
            let _descriptor = Local(descriptor);
            let mut entry = EXPLICIT_ACCESS_W {
                grfAccessPermissions: access,
                grfAccessMode: GRANT_ACCESS,
                grfInheritance: if inherit { OBJECT_INHERIT_ACE } else { 0 },
                ..Default::default()
            };
            BuildTrusteeWithSidW(&mut entry.Trustee, self.0);
            let mut acl = null_mut();
            checked_code(SetEntriesInAclW(1, &entry, old, &mut acl))?;
            let _acl = Local(acl.cast());
            checked_code(SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                acl,
                null(),
            ))?;

            if access & FILE_WRITE_DATA != 0 {
                // A low-integrity process also requires a low mandatory label.
                let mut sd = null_mut();
                check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    windows_sys::core::w!("S:(ML;OI;NW;;;LW)"),
                    SDDL_REVISION_1,
                    &mut sd,
                    null_mut(),
                ))?;
                let _label = Local(sd);
                let (mut present, mut defaulted, mut label) = (0, 0, null_mut());
                check(GetSecurityDescriptorSacl(
                    sd,
                    &mut present,
                    &mut label,
                    &mut defaulted,
                ))?;
                if present == 0 || label.is_null() {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                checked_code(SetNamedSecurityInfoW(
                    path.as_ptr(),
                    SE_FILE_OBJECT,
                    LABEL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    null(),
                    label,
                ))?;
            }
        }
        Ok(())
    }

    fn prepare(&self, attempt: &Path, runner: &Path) -> io::Result<()> {
        let ws = attempt.join("Workspace");
        for dir in [
            attempt,
            &ws,
            &ws.join("Input"),
            &ws.join("Projects"),
            &ws.join("Contexts"),
        ] {
            self.grant(dir, FILE_GENERIC_READ | FILE_TRAVERSE, false)?;
        }
        self.grant(&attempt.join("project.flow.json"), FILE_GENERIC_READ, false)?;
        for entry in fs::read_dir(ws.join("Input"))? {
            self.grant(&entry?.path(), FILE_GENERIC_READ, false)?;
        }
        let rw = FILE_GENERIC_READ | FILE_GENERIC_WRITE;
        self.grant(&ws.join(".session"), rw, false)?;
        self.grant(&attempt.join("result.json"), rw, false)?;
        self.grant(&ws.join("Output"), rw | DELETE | FILE_DELETE_CHILD, true)?;
        self.grant(runner, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, false)
    }
}
struct RunnerCopy(PathBuf);
impl Drop for RunnerCopy {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct Attributes(Vec<usize>);
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast()) };
    }
}

fn build_custom_env_block(entries: &[(String, std::ffi::OsString)]) -> Vec<u16> {
    let mut sorted: Vec<(&str, &OsStr)> =
        entries.iter().map(|(k, v)| (k.as_str(), v.as_os_str())).collect();
    sorted.sort_by(|a, b| a.0.to_ascii_uppercase().cmp(&b.0.to_ascii_uppercase()));
    let mut env = Vec::new();
    for (key, value) in sorted {
        push_env_entry(&mut env, key, value);
    }
    if env.is_empty() {
        env.push(0);
    }
    env.push(0);
    env
}

pub(super) struct Process {
    process: OwnedHandle,
    job: OwnedHandle,
    _runner: Option<RunnerCopy>,
    _sandbox: Option<Sandbox>,
}

impl Process {
    pub(super) fn try_wait(&mut self) -> io::Result<Option<bool>> {
        let mut code = 0;
        // SAFETY: a live process handle is retained for both queries.
        unsafe {
            match WaitForSingleObject(self.process.as_raw_handle(), 0) {
                WAIT_TIMEOUT => return Ok(None),
                WAIT_OBJECT_0 => (),
                _ => return Err(io::Error::last_os_error()),
            }
            check(GetExitCodeProcess(self.process.as_raw_handle(), &mut code))?;
        }
        Ok(Some(code == 0))
    }

    pub(super) fn terminate(&mut self) -> io::Result<()> {
        if self.try_wait()?.is_none() {
            // SAFETY: both handles remain valid and owned through the wait.
            unsafe {
                check(TerminateJobObject(self.job.as_raw_handle(), 1))?;
                if WaitForSingleObject(self.process.as_raw_handle(), INFINITE) != WAIT_OBJECT_0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        Ok(())
    }
}

pub(super) fn spawn(exe: &Path, attempt: &Path, memory: u64, _: u64) -> io::Result<Process> {
    // Never change access to the installed executable, agent, or parent folders.
    let path = attempt.join(".runner.exe");
    let mut out = File::create_new(&path)?;
    let runner = RunnerCopy(path);
    io::copy(&mut File::open(exe)?, &mut out)?;
    out.sync_all()?;
    drop(out);
    let sandbox = Sandbox::new()?;
    sandbox.prepare(attempt, &runner.0)?;
    let caps = SECURITY_CAPABILITIES {
        AppContainerSid: sandbox.0,
        ..Default::default()
    };

    // SAFETY: job and process handles are transferred directly to OwnedHandle.
    // The two attribute values are kept alive through CreateProcessW. Assign
    // the job at creation, with no window for an uncontained process to run.
    unsafe {
        let raw = CreateJobObjectW(null(), null());
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = OwnedHandle::from_raw_handle(raw);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_JOB_MEMORY
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        limits.JobMemoryLimit = memory as usize;
        check(SetInformationJobObject(
            raw,
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of_val(&limits) as u32,
        ))?;

        let mut size = 0;
        InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut size);
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
        let list = storage.as_mut_ptr().cast();
        check(InitializeProcThreadAttributeList(list, 2, 0, &mut size))?;
        let _attributes = Attributes(storage);
        check(UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
            (&raw as *const HANDLE).cast(),
            size_of_val(&raw),
            null_mut(),
            null(),
        ))?;
        check(UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            (&caps as *const SECURITY_CAPABILITIES).cast(),
            size_of_val(&caps),
            null_mut(),
            null(),
        ))?;

        let mut info = STARTUPINFOEXW::default();
        info.StartupInfo.cb = size_of_val(&info) as u32;
        info.lpAttributeList = list;
        let mut process = PROCESS_INFORMATION::default();
        let mut args = Vec::new();
        push_quoted_arg(&mut args, runner.0.as_os_str());
        args.push(b' ' as u16);
        push_quoted_arg(&mut args, attempt.as_os_str());
        args.push(0);
        let root = std::env::var_os("SystemRoot")
            .ok_or_else(|| io::Error::other("SystemRoot environment variable is missing"))?;
        let env = build_env_block(attempt.as_os_str(), root.as_os_str());
        check(CreateProcessW(
            wide(&runner.0).as_ptr(),
            args.as_mut_ptr(),
            null(),
            null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            env.as_ptr().cast(),
            wide(attempt).as_ptr(),
            &info.StartupInfo,
            &mut process,
        ))
        .map_err(|e| io::Error::other(format!("create process failed {e}")))?;
        CloseHandle(process.hThread);
        Ok(Process {
            process: OwnedHandle::from_raw_handle(process.hProcess),
            job,
            _runner: Some(runner),
            _sandbox: Some(sandbox),
        })
    }
}

pub(super) fn spawn_db(
    exe: &Path,
    attempt: &Path,
    args: &[std::ffi::OsString],
    env_entries: &[(String, std::ffi::OsString)],
    memory_mb: u64,
    _timeout: u64,
) -> io::Result<Process> {
    // Cap inner db-stage job to 512..=1536 MiB so it always fits inside limit_service()'s 2 GiB cap.
    let memory = memory_mb
        .clamp(512, 1536)
        .checked_mul(1024 * 1024)
        .ok_or(io::ErrorKind::InvalidInput)?;

    // SAFETY: Handles are transferred to OwnedHandle immediately after creation.
    // The child starts suspended and is assigned to its dedicated Job Object
    // before ResumeThread runs, so no untrusted DB driver code runs uncontained.
    unsafe {
        let raw = CreateJobObjectW(null(), null());
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = OwnedHandle::from_raw_handle(raw);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_JOB_MEMORY
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        limits.JobMemoryLimit = memory as usize;
        check(SetInformationJobObject(
            raw,
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of_val(&limits) as u32,
        ))?;

        let mut info = STARTUPINFOW::default();
        info.cb = size_of_val(&info) as u32;
        let mut process = PROCESS_INFORMATION::default();
        let mut cmdline = Vec::new();
        push_quoted_arg(&mut cmdline, exe.as_os_str());
        for arg in args {
            cmdline.push(b' ' as u16);
            push_quoted_arg(&mut cmdline, arg.as_os_str());
        }
        cmdline.push(0);
        let env = build_custom_env_block(env_entries);
        check(CreateProcessW(
            wide(exe).as_ptr(),
            cmdline.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            env.as_ptr().cast(),
            wide(attempt).as_ptr(),
            &info,
            &mut process,
        ))
        .map_err(|e| io::Error::other(format!("create db-stage process failed {e}")))?;
        let proc_handle = OwnedHandle::from_raw_handle(process.hProcess);
        let thread_handle = OwnedHandle::from_raw_handle(process.hThread);
        if let Err(err) = check(AssignProcessToJobObject(
            job.as_raw_handle(),
            proc_handle.as_raw_handle(),
        )) {
            let _ = TerminateProcess(proc_handle.as_raw_handle(), 1);
            let _ = WaitForSingleObject(proc_handle.as_raw_handle(), INFINITE);
            return Err(io::Error::other(format!(
                "assign db-stage job failed {err}"
            )));
        }
        if ResumeThread(thread_handle.as_raw_handle()) == u32::MAX {
            let err = io::Error::last_os_error();
            let _ = TerminateProcess(proc_handle.as_raw_handle(), 1);
            let _ = WaitForSingleObject(proc_handle.as_raw_handle(), INFINITE);
            return Err(err);
        }
        Ok(Process {
            process: proc_handle,
            job,
            _runner: None,
            _sandbox: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_arg_escapes_trailing_backslashes_and_preserves_unicode() {
        let mut buf = Vec::new();
        push_quoted_arg(&mut buf, OsStr::new(r"C:\データ\Café\"));
        assert_eq!(String::from_utf16(&buf).unwrap(), r#""C:\データ\Café\\""#);

        buf.clear();
        push_quoted_arg(&mut buf, OsStr::new(r#"C:\a\"b\\"#));
        assert_eq!(String::from_utf16(&buf).unwrap(), r#""C:\a\\\"b\\\\""#);
    }

    #[test]
    fn env_block_preserves_unicode_and_order() {
        let env = build_env_block(OsStr::new(r"C:\work\日本語\🎉"), OsStr::new(r"C:\Windows"));
        assert!(env.ends_with(&[0, 0]));
        let decoded = String::from_utf16(&env[..env.len() - 1]).unwrap();
        let entries: Vec<&str> = decoded.split('\0').collect();
        assert_eq!(
            entries,
            vec![
                r"APPDATA=C:\work\日本語\🎉",
                r"LOCALAPPDATA=C:\work\日本語\🎉",
                "RAYON_NUM_THREADS=2",
                r"SystemRoot=C:\Windows",
                r"TEMP=C:\work\日本語\🎉",
                r"TMP=C:\work\日本語\🎉",
                r"USERPROFILE=C:\work\日本語\🎉",
                r"windir=C:\Windows",
                "",
            ]
        );
    }
}
