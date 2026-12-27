use crate::error::{CancelFlag, FlowError, FlowResult};
use crate::workspace::{atomic_write, read_limited, require_local, Workspace};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const DEFAULT_TIMEOUT_SECS: u64 = 60;
const DEFAULT_IGNORE: &str = "\
# PipeCraft Studio workspace ignores\r\n\
.session\r\n\
.publish/\r\n\
*.tmp\r\n\
Output/\r\n\
Connections/\r\n";

#[derive(Clone, Debug)]
pub struct GitChange {
    pub code: String,
    pub path: String,
}

#[derive(Clone, Debug)]
pub struct GitCommitInfo {
    pub hash: String,
    pub date: String,
    pub author: String,
    pub message: String,
}

#[derive(Clone, Debug, Default)]
pub struct GitStatusInfo {
    pub git_available: bool,
    pub git_path: String,
    pub initialized: bool,
    pub branch: String,
    pub remote_url: String,
    pub user_name: String,
    pub user_email: String,
    pub ahead: i32,
    pub behind: i32,
    pub changes: Vec<GitChange>,
    pub history: Vec<GitCommitInfo>,
    pub branches: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct GitCommandResult {
    pub exit_code: i32,
    pub output: String,
    pub error: String,
}

impl GitCommandResult {
    pub fn combined(&self) -> String {
        let out = self.output.trim();
        let err = self.error.trim();
        if err.is_empty() {
            out.to_string()
        } else if out.is_empty() {
            err.to_string()
        } else {
            format!("{}\n{}", out, err)
        }
    }
}

pub fn find_git() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    #[cfg(windows)]
    {
        if let Ok(pf) = std::env::var("ProgramFiles") {
            candidates.push(PathBuf::from(pf).join("Git\\cmd\\git.exe"));
        }
        if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
            candidates.push(PathBuf::from(pf86).join("Git\\cmd\\git.exe"));
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            candidates.push(PathBuf::from(local).join("Programs\\Git\\cmd\\git.exe"));
        }
        if let Ok(path_env) = std::env::var("PATH") {
            for dir in path_env.split(';') {
                let t = dir.trim().trim_matches('"');
                if !t.is_empty() {
                    candidates.push(PathBuf::from(t).join("git.exe"));
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(path_env) = std::env::var("PATH") {
            for dir in path_env.split(':') {
                let t = dir.trim();
                if !t.is_empty() {
                    candidates.push(PathBuf::from(t).join("git"));
                }
            }
        }
        candidates.push(PathBuf::from("/usr/bin/git"));
    }

    for cand in candidates {
        if cand.is_file() {
            if let Ok(abs) = std::fs::canonicalize(&cand) {
                // Strip Windows extended-length prefix \\?\ if present
                let s = abs.to_string_lossy();
                if let Some(stripped) = s.strip_prefix(r"\\?\") {
                    return Some(PathBuf::from(stripped));
                }
                return Some(abs);
            }
            return Some(cand);
        }
    }
    None
}

pub fn validate_branch(branch: &str) -> FlowResult<()> {
    let b = branch.trim();
    if b.is_empty() {
        return Err(FlowError::invalid(
            "Enter a branch name (for example, main).",
        ));
    }
    let invalid_char = b.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\' | '\u{FEFF}')
    });
    let invalid_component = b
        .split('/')
        .any(|part| part.is_empty() || part.starts_with('.') || part.ends_with(".lock"));
    if b.chars().count() > 80
        || invalid_char
        || invalid_component
        || b == "@"
        || b.starts_with('-')
        || b.starts_with('/')
        || b.ends_with('/')
        || b.starts_with('.')
        || b.ends_with('.')
        || b.contains("..")
        || b.contains("@{")
        || b.ends_with(".lock")
        || b.contains("//")
    {
        return Err(FlowError::invalid(
            "Use a valid branch name with letters, numbers, dots, hyphens, underscores or slashes.",
        ));
    }
    Ok(())
}

pub fn validate_remote_url(url: &str) -> FlowResult<()> {
    let u = url.trim();
    if u.is_empty() {
        return Err(FlowError::invalid(
            "Enter a Git remote URL (for example, https://github.com/user/repo.git).",
        ));
    }
    if u.chars().count() > 512 || u.chars().any(|c| c.is_control()) || u.starts_with('-') {
        return Err(FlowError::invalid(
            "Enter a valid Git remote URL without control characters or leading dashes.",
        ));
    }
    let lower = u.to_ascii_lowercase();
    if lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("ssh://")
        || lower.starts_with("file://")
    {
        if let Some(rest) = u.split_once("://").map(|(_, r)| r) {
            if !rest.is_empty() && !rest.contains(char::is_whitespace) {
                return Ok(());
            }
        }
        return Err(FlowError::invalid("Enter a valid Git remote URL."));
    }
    // SCP-like syntax: git@host:path/repo.git
    if let Some((user_host, path)) = u.split_once(':') {
        if let Some((user, host)) = user_host.split_once('@') {
            let ok_uh = |s: &str| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            };
            let ok_path = !path.is_empty()
                && !path.starts_with('-')
                && path.chars().all(|c| {
                    !c.is_control()
                        && !c.is_whitespace()
                        && c != '\u{FEFF}'
                        && (c.is_ascii_alphanumeric()
                            || matches!(c, '.' | '_' | '/' | '-' | '~')
                            || !c.is_ascii())
                });
            if ok_uh(user) && ok_uh(host) && ok_path {
                return Ok(());
            }
        }
    }
    // Local drive path (Windows: C:\... or C:/...)
    let bytes = u.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        require_local(Path::new(u))?;
        return Ok(());
    }
    Err(FlowError::invalid(
        "Use an https://, ssh://, git@host:repo.git, or local disk path for the Git remote.",
    ))
}

pub fn validate_identity(name: &str, email: &str) -> FlowResult<()> {
    if !name.trim().is_empty()
        && (name.chars().count() > 120
            || name.chars().any(|c| c.is_control())
            || name.starts_with('-'))
    {
        return Err(FlowError::invalid("Enter a valid Git author name."));
    }
    if !email.trim().is_empty()
        && (email.chars().count() > 160
            || email.chars().any(|c| c.is_control())
            || email.starts_with('-')
            || !email.contains('@')
            || email.starts_with('@'))
    {
        return Err(FlowError::invalid("Enter a valid Git author email."));
    }
    Ok(())
}

pub fn is_repository(root: &Path) -> bool {
    let dot_git = root.join(".git");
    dot_git.is_dir() || dot_git.is_file()
}

pub fn ensure_gitignore(root: &Path) -> FlowResult<()> {
    require_local(root)?;
    let ignore_path = root.join(".gitignore");
    if !ignore_path.exists() {
        return atomic_write(&ignore_path, true, |f| {
            f.write_all(DEFAULT_IGNORE.as_bytes()).map_err(Into::into)
        });
    }
    let existing_bytes = read_limited(&ignore_path, 64 * 1024)?;
    let existing_raw = String::from_utf8_lossy(&existing_bytes);
    let existing = existing_raw.strip_prefix('\u{FEFF}').unwrap_or(&existing_raw);
    let lines: Vec<String> = existing
        .lines()
        .map(|l| l.trim().to_ascii_lowercase())
        .collect();
    let required = [".session", ".publish/", "*.tmp", "Output/", "Connections/"];
    let missing: Vec<&str> = required
        .iter()
        .copied()
        .filter(|req| !lines.iter().any(|l| l == &req.to_ascii_lowercase()))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let mut updated = existing.trim_end_matches(['\r', '\n']).to_string();
    updated.push_str("\r\n");
    updated.push_str(&missing.join("\r\n"));
    updated.push_str("\r\n");
    atomic_write(&ignore_path, true, |f| {
        f.write_all(updated.as_bytes()).map_err(Into::into)
    })
}

pub fn run_git(
    root: &Path,
    cancel: &CancelFlag,
    args: &[&str],
) -> FlowResult<GitCommandResult> {
    cancel.check()?;
    require_local(root)?;
    let git = find_git().ok_or_else(|| {
        FlowError::invalid(
            "Git was not found on this computer. Install Git for Windows, then try again.",
        )
    })?;

    let mut cmd = Command::new(&git);
    cmd.args([
        "-c",
        "core.quotepath=false",
        "-c",
        "i18n.logOutputEncoding=UTF-8",
        "-c",
        "i18n.commitEncoding=UTF-8",
    ])
    .args(args)
    .current_dir(root)
    .env("GIT_TERMINAL_PROMPT", "0")
    .env("LC_MESSAGES", "C")
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().map_err(FlowError::from)?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe {
            let _ = std::io::Read::read_to_end(&mut s, &mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe {
            let _ = std::io::Read::read_to_end(&mut s, &mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let deadline = Instant::now() + Duration::from_secs(DEFAULT_TIMEOUT_SECS);
    let status = loop {
        if cancel.is_canceled() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(FlowError::Canceled);
        }
        if let Some(st) = child.try_wait().map_err(FlowError::from)? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(FlowError::invalid(format!(
                "The Git command timed out after {} seconds.",
                DEFAULT_TIMEOUT_SECS
            )));
        }
        std::thread::sleep(Duration::from_millis(20));
    };

    let output = out_thread.join().unwrap_or_default();
    let error = err_thread.join().unwrap_or_default();
    Ok(GitCommandResult {
        exit_code: status.code().unwrap_or(-1),
        output,
        error,
    })
}

fn run_or_throw(root: &Path, cancel: &CancelFlag, args: &[&str]) -> FlowResult<GitCommandResult> {
    let res = run_git(root, cancel, args)?;
    if res.exit_code != 0 {
        let msg = res.combined();
        return Err(FlowError::invalid(if msg.is_empty() {
            format!("Git command failed with exit code {}.", res.exit_code)
        } else {
            msg
        }));
    }
    Ok(res)
}

pub fn inspect(workspace: &Workspace, cancel: &CancelFlag) -> FlowResult<GitStatusInfo> {
    let mut status = GitStatusInfo {
        branch: "main".to_string(),
        ..Default::default()
    };
    let Some(git) = find_git() else {
        return Ok(status);
    };
    status.git_available = true;
    status.git_path = git.to_string_lossy().into_owned();
    if !is_repository(&workspace.root) {
        return Ok(status);
    }

    status.initialized = true;
    let branch_res = run_git(&workspace.root, cancel, &["symbolic-ref", "--short", "HEAD"])?;
    if branch_res.exit_code == 0 && !branch_res.output.trim().is_empty() {
        status.branch = branch_res.output.trim().to_string();
    } else {
        let rev = run_git(&workspace.root, cancel, &["rev-parse", "--short", "HEAD"])?;
        status.branch = if rev.exit_code == 0 && !rev.output.trim().is_empty() {
            rev.output.trim().to_string()
        } else {
            "main".to_string()
        };
    }

    let remote_res = run_git(&workspace.root, cancel, &["remote", "get-url", "origin"])?;
    if remote_res.exit_code == 0 {
        status.remote_url = remote_res.output.trim().to_string();
    }

    let name_res = run_git(&workspace.root, cancel, &["config", "user.name"])?;
    if name_res.exit_code == 0 {
        status.user_name = name_res.output.trim().to_string();
    }
    let email_res = run_git(&workspace.root, cancel, &["config", "user.email"])?;
    if email_res.exit_code == 0 {
        status.user_email = email_res.output.trim().to_string();
    }

    let branches_res = run_git(
        &workspace.root,
        cancel,
        &["branch", "--format=%(refname:short)"],
    )?;
    if branches_res.exit_code == 0 {
        for line in branches_res.output.lines() {
            let b = line.trim();
            if !b.is_empty() {
                status.branches.push(b.to_string());
            }
        }
    }
    if !status.branches.contains(&status.branch) {
        status.branches.insert(0, status.branch.clone());
    }

    let ab_res = run_git(
        &workspace.root,
        cancel,
        &["rev-list", "--left-right", "--count", "@{upstream}...HEAD"],
    )?;
    if ab_res.exit_code == 0 {
        let parts: Vec<&str> = ab_res.output.split_whitespace().collect();
        if parts.len() == 2 {
            status.behind = parts[0].parse().unwrap_or(0);
            status.ahead = parts[1].parse().unwrap_or(0);
        }
    }

    let st_res = run_git(
        &workspace.root,
        cancel,
        &["status", "--porcelain=v1", "-z", "-uall"],
    )?;
    if st_res.exit_code == 0 {
        let mut entries = st_res.output.split('\0');
        while let Some(entry) = entries.next() {
            if entry.is_empty() {
                continue;
            }
            let bytes = entry.as_bytes();
            if bytes.len() < 4 || !entry.is_char_boundary(2) || !entry.is_char_boundary(3) {
                continue;
            }
            let x = bytes[0];
            let y = bytes[1];
            let code_raw = entry[..2].trim();
            let code = if code_raw.is_empty() { "M" } else { code_raw };
            let file = &entry[3..];
            if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
                let _orig_path = entries.next();
            }
            status.changes.push(GitChange {
                code: code.to_string(),
                path: file.to_string(),
            });
        }
    }

    let log_res = run_git(
        &workspace.root,
        cancel,
        &[
            "log",
            "-n",
            "20",
            "--date=short",
            "--pretty=format:%h%x09%ad%x09%an%x09%s",
        ],
    )?;
    if log_res.exit_code == 0 {
        for line in log_res.output.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() >= 4 {
                status.history.push(GitCommitInfo {
                    hash: parts[0].to_string(),
                    date: parts[1].to_string(),
                    author: parts[2].to_string(),
                    message: parts[3..].join("\t"),
                });
            }
        }
    }

    Ok(status)
}

pub fn initialize(
    workspace: &Workspace,
    branch: &str,
    remote_url: &str,
    cancel: &CancelFlag,
) -> FlowResult<String> {
    validate_branch(branch)?;
    let b = branch.trim();
    if !remote_url.trim().is_empty() {
        validate_remote_url(remote_url)?;
    }
    ensure_gitignore(&workspace.root)?;

    let init = run_git(&workspace.root, cancel, &["init", "-b", b])?;
    if init.exit_code != 0 {
        run_or_throw(&workspace.root, cancel, &["init"])?;
        let head_ref = format!("refs/heads/{}", b);
        let _ = run_git(&workspace.root, cancel, &["symbolic-ref", "HEAD", &head_ref]);
    }
    if !remote_url.trim().is_empty() {
        set_remote(workspace, remote_url, cancel)?;
    }
    Ok(format!("Initialized Git repository on branch {}.", b))
}

pub fn set_remote(
    workspace: &Workspace,
    remote_url: &str,
    cancel: &CancelFlag,
) -> FlowResult<String> {
    validate_remote_url(remote_url)?;
    let u = remote_url.trim();
    let exists = run_git(&workspace.root, cancel, &["remote", "get-url", "origin"])?;
    if exists.exit_code == 0 {
        run_or_throw(&workspace.root, cancel, &["remote", "set-url", "origin", u])?;
    } else {
        run_or_throw(&workspace.root, cancel, &["remote", "add", "origin", u])?;
    }
    Ok(format!("Saved remote origin -> {}", u))
}

pub fn set_identity(
    workspace: &Workspace,
    name: &str,
    email: &str,
    cancel: &CancelFlag,
) -> FlowResult<()> {
    validate_identity(name, email)?;
    if !name.trim().is_empty() {
        run_or_throw(&workspace.root, cancel, &["config", "user.name", name.trim()])?;
    }
    if !email.trim().is_empty() {
        run_or_throw(&workspace.root, cancel, &["config", "user.email", email.trim()])?;
    }
    Ok(())
}

pub fn switch_or_create_branch(
    workspace: &Workspace,
    branch: &str,
    create: bool,
    cancel: &CancelFlag,
) -> FlowResult<String> {
    validate_branch(branch)?;
    let b = branch.trim();
    if create {
        run_or_throw(&workspace.root, cancel, &["checkout", "-b", b])?;
        Ok(format!("Created and switched to branch {}.", b))
    } else {
        run_or_throw(&workspace.root, cancel, &["checkout", b])?;
        Ok(format!("Switched to branch {}.", b))
    }
}

pub fn commit_all(
    workspace: &Workspace,
    message: &str,
    author_name: Option<&str>,
    author_email: Option<&str>,
    cancel: &CancelFlag,
) -> FlowResult<String> {
    let msg = message.trim();
    if msg.is_empty() {
        return Err(FlowError::invalid("Enter a commit message."));
    }
    if msg.chars().count() > 500 || msg.contains('\0') {
        return Err(FlowError::invalid(
            "Keep the commit message to 500 characters without null characters.",
        ));
    }
    ensure_gitignore(&workspace.root)?;
    let an = author_name.unwrap_or("");
    let ae = author_email.unwrap_or("");
    if !an.trim().is_empty() || !ae.trim().is_empty() {
        set_identity(workspace, an, ae, cancel)?;
    }

    let check_name = run_git(&workspace.root, cancel, &["config", "user.name"])?;
    let check_email = run_git(&workspace.root, cancel, &["config", "user.email"])?;
    if check_name.exit_code != 0
        || check_name.output.trim().is_empty()
        || check_email.exit_code != 0
        || check_email.output.trim().is_empty()
    {
        return Err(FlowError::invalid(
            "Enter your Git Author Name and Email below before committing.",
        ));
    }

    run_or_throw(&workspace.root, cancel, &["add", "-A"])?;
    let staged = run_git(&workspace.root, cancel, &["diff", "--cached", "--quiet"])?;
    if staged.exit_code == 0 {
        return Err(FlowError::invalid("No workspace changes to commit."));
    }

    let commit = run_or_throw(&workspace.root, cancel, &["commit", "-m", msg])?;
    Ok(commit.combined())
}

pub fn push(workspace: &Workspace, cancel: &CancelFlag) -> FlowResult<String> {
    let status = inspect(workspace, cancel)?;
    if !status.initialized {
        return Err(FlowError::invalid(
            "Initialize the workspace Git repository first.",
        ));
    }
    if status.remote_url.trim().is_empty() {
        return Err(FlowError::invalid(
            "Set a remote origin URL before pushing.",
        ));
    }
    validate_branch(&status.branch)?;
    let res = run_or_throw(
        &workspace.root,
        cancel,
        &["push", "-u", "origin", &status.branch],
    )?;
    let combined = res.combined();
    Ok(if combined.is_empty() {
        format!("Pushed {} to origin.", status.branch)
    } else {
        combined
    })
}

pub fn pull(workspace: &Workspace, cancel: &CancelFlag) -> FlowResult<String> {
    let status = inspect(workspace, cancel)?;
    if !status.initialized {
        return Err(FlowError::invalid(
            "Initialize the workspace Git repository first.",
        ));
    }
    if status.remote_url.trim().is_empty() {
        return Err(FlowError::invalid(
            "Set a remote origin URL before pulling.",
        ));
    }
    validate_branch(&status.branch)?;
    let res = run_or_throw(
        &workspace.root,
        cancel,
        &["pull", "--ff-only", "origin", &status.branch],
    )?;
    let combined = res.combined();
    Ok(if combined.is_empty() {
        format!("Up to date with origin/{}.", status.branch)
    } else {
        combined
    })
}
