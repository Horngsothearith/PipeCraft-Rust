use crate::context;
use crate::database::DbProfile;
use crate::delimited;
use crate::error::{CancelFlag, FlowError, FlowResult};
use crate::project::{Project, COMPONENTS};
use crate::records;
use crate::table::Table;
use crate::workbook;
use ahash::AHashSet;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const PROJECT_SUFFIX: &str = ".flow.json";
pub const CONNECTION_SUFFIX: &str = ".db.json";
pub const CONTEXT_SUFFIX: &str = ".ctx.txt";
pub const MAX_PROJECT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_CONNECTION_BYTES: usize = 64 * 1024;
pub const MAX_CONTEXT_BYTES: usize = 256 * 1024;
pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
pub const SUPPORTED_INPUTS: &[&str] = &[".csv", ".tsv", ".xlsx", ".json", ".jsonl", ".xml"];

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct Workspace {
    pub root: PathBuf,
    _lease: File,
}

impl Workspace {
    pub fn open(app_directory: &Path) -> FlowResult<Self> {
        let workspace = Self::open_attempt(app_directory)?;
        for dir in [
            workspace.projects_dir(),
            workspace.connections_dir(),
            workspace.contexts_dir(),
        ] {
            require_local(&dir)?;
            platform::create_dir_all(&dir)?;
        }
        Ok(workspace)
    }

    /// A scheduled CSV run needs only its input snapshot, private output
    /// folder and lease. Never create or load desktop connection profiles.
    pub fn open_attempt(app_directory: &Path) -> FlowResult<Self> {
        require_local(app_directory)?;
        let root = app_directory.join("Workspace");
        for dir in [root.clone(), root.join("Input"), root.join("Output")] {
            require_local(&dir)?;
            platform::create_dir_all(&dir)?;
        }
        let lock_path = root.join(".session");
        require_local(&lock_path)?;
        let lease = open_regular(&lock_path, Access::Private).and_then(|file| {
            file.try_lock().map_err(io::Error::from)?;
            Ok(file)
        }).map_err(|_| {
            FlowError::io(
                "This workspace is in use. Close its other window or extract a separate copy to a writable folder.",
            )
        })?;
        Ok(Self {
            root,
            _lease: lease,
        })
    }

    pub fn input_dir(&self) -> PathBuf {
        self.root.join("Input")
    }
    pub fn output_dir(&self) -> PathBuf {
        self.root.join("Output")
    }
    pub fn projects_dir(&self) -> PathBuf {
        self.root.join("Projects")
    }
    pub fn connections_dir(&self) -> PathBuf {
        self.root.join("Connections")
    }
    pub fn contexts_dir(&self) -> PathBuf {
        self.root.join("Contexts")
    }
    fn stars_path(&self) -> PathBuf {
        self.root.join("saved.txt")
    }
    fn saved_references_path(&self) -> PathBuf {
        self.root.join("saved-references.txt")
    }

    pub fn read_input_bytes(&self, file: &str, extensions: &[&str]) -> FlowResult<Vec<u8>> {
        if file.trim().is_empty() {
            return Err(FlowError::invalid("Choose a file from Workspace\\Input."));
        }
        check_input_name(file, extensions)?;
        let path = self.input_dir().join(file);
        read_limited(&path, MAX_INPUT_BYTES).map_err(|e| match e {
            FlowError::Io(ref msg) if msg.contains("NotFound") || msg.contains("cannot find") => {
                FlowError::invalid(format!(
                    "Place {} in Workspace\\Input, then try again.",
                    file
                ))
            }
            other => other,
        })
    }

    pub fn read_input_text(&self, file: &str) -> FlowResult<String> {
        let bytes = self.read_input_bytes(file, &[".csv", ".tsv"])?;
        let slice = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            &bytes[3..]
        } else {
            &bytes[..]
        };
        std::str::from_utf8(slice)
            .map(|s| s.to_string())
            .map_err(|_| FlowError::invalid(format!("Save {} in UTF-8 and try again.", file)))
    }

    pub fn list_inputs(&self, extensions: &[&str]) -> FlowResult<Vec<String>> {
        let allowed = if extensions.is_empty() {
            SUPPORTED_INPUTS
        } else {
            extensions
        };
        list_files(&self.input_dir(), true, allowed)
    }

    pub fn list_projects(&self) -> FlowResult<Vec<String>> {
        list_files(&self.projects_dir(), false, &[])
    }

    pub fn list_connections(&self) -> FlowResult<Vec<String>> {
        let dir = self.connections_dir();
        require_local(&dir)?;
        if !dir.exists() {
            return Ok(Vec::new());
        }
        list_suffixed(&dir, CONNECTION_SUFFIX)
    }

    fn connection_path(&self, name: &str) -> FlowResult<PathBuf> {
        check_name(name)?;
        let path = self
            .connections_dir()
            .join(format!("{}{}", name, CONNECTION_SUFFIX));
        require_local(&path)?;
        Ok(path)
    }

    pub fn open_connection(&self, name: &str) -> FlowResult<DbProfile> {
        if name.trim().is_empty() {
            return Err(FlowError::invalid("Choose a saved database connection."));
        }
        let bytes = read_limited(&self.connection_path(name)?, MAX_CONNECTION_BYTES).map_err(
            |e| match e {
                FlowError::Io(ref msg)
                    if msg.contains("NotFound") || msg.contains("cannot find") =>
                {
                    FlowError::invalid(format!(
                        "Database connection “{}” was not found. Create it in DB Connections.",
                        name
                    ))
                }
                other => other,
            },
        )?;
        let mut profile = DbProfile::deserialize(&bytes)?;
        profile.name = name.to_string();
        Ok(profile)
    }

    pub fn save_connection(&self, profile: &DbProfile, overwrite: bool) -> FlowResult<()> {
        let dir = self.connections_dir();
        require_local(&dir)?;
        platform::create_dir_all(&dir)?;
        let path = self.connection_path(&profile.name)?;
        let bytes = profile.serialize()?;
        if bytes.len() > MAX_CONNECTION_BYTES {
            return Err(FlowError::invalid("The connection settings are too large."));
        }
        if !overwrite && path.exists() {
            return Err(FlowError::io(
                "A database connection with that name already exists. Choose a different name.",
            ));
        }
        atomic_write(&path, overwrite, |f| {
            f.write_all(&bytes).map_err(Into::into)
        })
    }

    pub fn delete_connection(&self, name: &str) -> FlowResult<()> {
        let path = self.connection_path(name)?;
        if path.exists() {
            fs::remove_file(&path)?;
        }
        Ok(())
    }

    pub fn list_contexts(&self) -> FlowResult<Vec<String>> {
        let dir = self.contexts_dir();
        require_local(&dir)?;
        if !dir.exists() {
            return Ok(Vec::new());
        }
        list_suffixed(&dir, CONTEXT_SUFFIX)
    }

    fn context_path(&self, name: &str) -> FlowResult<PathBuf> {
        check_name(name)?;
        let path = self
            .contexts_dir()
            .join(format!("{}{}", name, CONTEXT_SUFFIX));
        require_local(&path)?;
        Ok(path)
    }

    pub fn open_context(&self, name: &str) -> FlowResult<String> {
        if name.trim().is_empty() {
            return Err(FlowError::invalid("Choose a saved context."));
        }
        let bytes =
            read_limited(&self.context_path(name)?, MAX_CONTEXT_BYTES).map_err(|e| match e {
                FlowError::Io(ref msg)
                    if msg.contains("NotFound") || msg.contains("cannot find") =>
                {
                    FlowError::invalid(format!("Context “{}” was not found.", name))
                }
                other => other,
            })?;
        let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
        let text = std::str::from_utf8(slice)
            .map_err(|_| FlowError::invalid(format!("Save context “{}” in UTF-8.", name)))?
            .to_string();
        context::parse_context(Some(&text))?;
        Ok(text)
    }

    pub fn save_context(&self, name: &str, text: &str, overwrite: bool) -> FlowResult<()> {
        check_name(name)?;
        context::parse_context(Some(text))?;
        let bytes = text.as_bytes();
        if bytes.len() > MAX_CONTEXT_BYTES {
            return Err(FlowError::invalid("Context file is too large."));
        }
        let dir = self.contexts_dir();
        require_local(&dir)?;
        platform::create_dir_all(&dir)?;
        let path = self.context_path(name)?;
        if !overwrite && path.exists() {
            return Err(FlowError::io(
                "A context with that name already exists. Choose a different name.",
            ));
        }
        atomic_write(&path, overwrite, |f| f.write_all(bytes).map_err(Into::into))
    }

    pub fn delete_context(&self, name: &str) -> FlowResult<()> {
        let path = self.context_path(name)?;
        if path.exists() {
            fs::remove_file(&path)?;
        }
        Ok(())
    }

    fn project_path(&self, name: &str) -> FlowResult<PathBuf> {
        check_name(name)?;
        let path = self
            .projects_dir()
            .join(format!("{}{}", name, PROJECT_SUFFIX));
        require_local(&path)?;
        Ok(path)
    }

    pub fn open_project(&self, name: &str) -> FlowResult<Project> {
        let bytes = read_limited(&self.project_path(name)?, MAX_PROJECT_BYTES)?;
        let mut p = Project::deserialize(&bytes)?;
        p.name = name.to_string();
        Ok(p)
    }

    pub fn save_project(&self, project: &Project, overwrite: bool) -> FlowResult<()> {
        let path = self.project_path(&project.name)?;
        let bytes = project.serialize()?;
        if bytes.len() > MAX_PROJECT_BYTES {
            return Err(FlowError::invalid(
                "The project is too large. Use a file input instead.",
            ));
        }
        if !overwrite && path.exists() {
            return Err(FlowError::io(
                "A project with that name already exists. Choose a different name.",
            ));
        }
        atomic_write(&path, overwrite, |f| {
            f.write_all(&bytes).map_err(Into::into)
        })
    }

    pub fn export(
        &self,
        name: &str,
        format: &str,
        data: &Table,
        cancel: &CancelFlag,
    ) -> FlowResult<String> {
        let mut pending = PendingExport::create(self, name, format, data, cancel)?;
        match pending.publish(cancel) {
            Ok(file) => Ok(file),
            Err(e) => {
                let _ = pending.discard();
                Err(e)
            }
        }
    }

    pub fn read_saved(&self) -> AHashSet<String> {
        let path = self.stars_path();
        let Ok(bytes) = read_limited(&path, 4096) else {
            return AHashSet::new();
        };
        let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
        let Ok(text) = std::str::from_utf8(slice) else {
            return AHashSet::new();
        };
        let valid: AHashSet<&str> = COMPONENTS.iter().map(|c| c.id).collect();
        text.lines()
            .map(str::trim)
            .filter(|id| valid.contains(id))
            .map(String::from)
            .collect()
    }

    pub fn write_saved(&self, ids: &AHashSet<String>) -> FlowResult<()> {
        let content: Vec<&str> = COMPONENTS
            .iter()
            .map(|c| c.id)
            .filter(|id| ids.contains(*id))
            .collect();
        let joined = content.join("\r\n");
        atomic_write(&self.stars_path(), true, |f| {
            f.write_all(joined.as_bytes()).map_err(Into::into)
        })
    }

    pub fn read_saved_references(&self) -> AHashSet<String> {
        let path = self.saved_references_path();
        let Ok(bytes) = read_limited(&path, 64 * 1024) else {
            return AHashSet::new();
        };
        let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
        let Ok(text) = std::str::from_utf8(slice) else {
            return AHashSet::new();
        };
        text.lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.chars().count() <= 128)
            .map(String::from)
            .collect()
    }

    pub fn write_saved_references(&self, names: &AHashSet<String>) -> FlowResult<()> {
        let mut sorted: Vec<&str> = names.iter().map(String::as_str).collect();
        sorted.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
        let joined = sorted.join("\r\n");
        atomic_write(&self.saved_references_path(), true, |f| {
            f.write_all(joined.as_bytes()).map_err(Into::into)
        })
    }
}

pub struct PendingExport {
    directory: PathBuf,
    name: String,
    suffix: &'static str,
    path: PathBuf,
}

impl PendingExport {
    pub fn create(
        workspace: &Workspace,
        name: &str,
        format: &str,
        data: &Table,
        cancel: &CancelFlag,
    ) -> FlowResult<Self> {
        check_name(name)?;
        cancel.check()?;
        let kind = format.trim().to_ascii_uppercase();
        let suffix = match kind.as_str() {
            "CSV" => ".csv",
            "TSV" => ".tsv",
            "XLSX" => ".xlsx",
            "JSON" => ".json",
            "JSONL" => ".jsonl",
            "XML" => ".xml",
            _ => return Err(FlowError::invalid("Unsupported export format.")),
        };
        let directory = workspace.output_dir();
        let path = write_temporary(&directory, |file| {
            match kind.as_str() {
                "CSV" => {
                    let mut w = BufWriter::with_capacity(65536, file);
                    delimited::write(data, &mut w, b',', cancel)?;
                    w.flush()?;
                }
                "TSV" => {
                    let mut w = BufWriter::with_capacity(65536, file);
                    delimited::write(data, &mut w, b'\t', cancel)?;
                    w.flush()?;
                }
                "XLSX" => {
                    workbook::write_xlsx(file, data, cancel)?;
                }
                "JSON" | "JSONL" | "XML" => {
                    records::write(file, data, &kind, cancel)?;
                }
                _ => return Err(FlowError::invalid("Unsupported export format.")),
            }
            cancel.check()?;
            Ok(())
        })?;
        Ok(Self {
            directory,
            name: name.to_string(),
            suffix,
            path,
        })
    }

    pub fn publish(&mut self, cancel: &CancelFlag) -> FlowResult<String> {
        for i in 1..=10_000 {
            cancel.check()?;
            let file = if i == 1 {
                format!("{}{}", self.name, self.suffix)
            } else {
                format!("{} ({}){}", self.name, i, self.suffix)
            };
            let dest = self.directory.join(&file);
            match rename_noreplace(&self.path, &dest) {
                Ok(()) => {
                    self.path = dest;
                    return Ok(file);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(FlowError::io("Choose a different output name."))
    }

    pub fn discard(&self) -> bool {
        if require_local(&self.path).is_err() {
            return false;
        }
        fs::remove_file(&self.path).is_ok()
    }
}

#[derive(Clone, Copy)]
enum Access {
    Read,
    Private, // Open or create, never truncate an existing file.
    New,
}

fn open_regular(path: &Path, access: Access) -> io::Result<File> {
    let file = platform::open(path, access)?;
    if !file.metadata()?.is_file() || !platform::single_link(&file)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected an ordinary, unlinked file.",
        ));
    }
    Ok(file)
}

/// The supervisor can pre-create this file and grant a sandboxed runner access
/// to that file alone. Never truncate an existing result or follow a link.
pub fn open_empty(path: &Path) -> FlowResult<File> {
    require_local(path)?;
    let file = open_regular(path, Access::Private)?;
    if file.metadata()?.len() != 0 {
        return Err(FlowError::invalid("Expected an empty file."));
    }
    Ok(file)
}

/// Atomically move a staged file or directory within a filesystem. No prior
/// existence check can replace the kernel's no-replace operation. A Linux sync
/// failure may follow a successful move, so callers must reconcile the target.
pub fn rename_noreplace(src: &Path, dst: &Path) -> io::Result<()> {
    for path in [src, dst] {
        require_local(path).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    platform::rename(src, dst, false)
}

/// Only for a single-use AppContainer worker. The supervisor must first
/// validate and protect the whole path. The restricted process cannot inspect
/// ancestors of its private attempt directory, and may never leave that root.
#[cfg(windows)]
pub fn restrict_to_attempt(attempt: &Path) -> FlowResult<()> {
    platform::restrict_to_attempt(attempt)?;
    require_local(attempt)
}

pub fn require_local(path: &Path) -> FlowResult<()> {
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return Err(FlowError::invalid(
            "Use a local drive path. Network, device and relative paths are blocked.",
        ));
    }
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        let bytes = raw.as_bytes();
        let valid_drive = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/');
        if !valid_drive
            || raw[2..].contains(':')
            || raw.contains('\0')
            || !platform::allowed_root(path, bytes[0])
        {
            return Err(FlowError::invalid(
                "Use a local drive path. Network, device and relative paths are blocked.",
            ));
        }
    }
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        if !matches!(comp, Component::Normal(_)) {
            continue;
        }
        #[cfg(windows)]
        if platform::prevalidated_ancestor(&cur) {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                #[cfg(windows)]
                let blocked = platform::blocked(&meta);
                #[cfg(not(windows))]
                let blocked = meta.is_symlink();
                if blocked || !(meta.is_dir() || meta.is_file()) {
                    return Err(FlowError::invalid(
                        "Use an ordinary local folder. Links, junctions, devices and offline files are blocked.",
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

pub fn check_name(name: &str) -> FlowResult<()> {
    if name.trim().is_empty()
        || name.chars().count() > 80
        || name != name.trim()
        || name.ends_with('.')
        || name.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '<' | '>'
                        | ':'
                        | '"'
                        | '/'
                        | '\\'
                        | '|'
                        | '?'
                        | '*'
                        | '\u{FEFF}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
    {
        return Err(FlowError::invalid(
            "Use a local name of 1–80 characters, without a path, reserved device name or trailing dot.",
        ));
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    let reserved = matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "COM¹"
            | "COM²"
            | "COM³"
            | "LPT¹"
            | "LPT²"
            | "LPT³"
    );
    if reserved {
        return Err(FlowError::invalid(
            "Use a local name of 1–80 characters, without a path, reserved device name or trailing dot.",
        ));
    }
    Ok(())
}

pub fn check_input_name(file: &str, extensions: &[&str]) -> FlowResult<()> {
    check_name(file)?;
    let allowed = if extensions.is_empty() {
        SUPPORTED_INPUTS
    } else {
        extensions
    };
    let lower = file.to_ascii_lowercase();
    if !allowed
        .iter()
        .any(|ext| lower.ends_with(&ext.to_ascii_lowercase()))
    {
        let labels: Vec<String> = allowed
            .iter()
            .map(|e| e.trim_start_matches('.').to_ascii_uppercase())
            .collect();
        return Err(FlowError::invalid(format!(
            "Choose a {} file in Workspace\\Input.",
            labels.join(" or ")
        )));
    }
    Ok(())
}

pub fn read_limited(path: &Path, max_bytes: usize) -> FlowResult<Vec<u8>> {
    require_local(path)?;
    let file = open_regular(path, Access::Read).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            FlowError::io("NotFound")
        } else {
            FlowError::from(e)
        }
    })?;
    let meta = file.metadata()?;
    if meta.len() > max_bytes as u64 {
        return Err(FlowError::invalid(format!(
            "This file exceeds the {} MiB size limit.",
            max_bytes / (1024 * 1024)
        )));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(FlowError::invalid(format!(
            "This file exceeds the {} MiB size limit.",
            max_bytes / (1024 * 1024)
        )));
    }
    Ok(buf)
}

fn list_files(dir: &Path, inputs: bool, extensions: &[&str]) -> FlowResult<Vec<String>> {
    require_local(dir)?;
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(out);
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let name = if inputs {
            if check_input_name(fname, extensions).is_err() {
                continue;
            }
            fname.to_string()
        } else {
            if !fname.to_ascii_lowercase().ends_with(PROJECT_SUFFIX) {
                continue;
            }
            let stem = &fname[..fname.len() - PROJECT_SUFFIX.len()];
            if check_name(stem).is_err() {
                continue;
            }
            stem.to_string()
        };
        if require_local(&path).is_ok() {
            out.push(name);
        }
    }
    out.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
    Ok(out)
}

fn list_suffixed(dir: &Path, suffix: &str) -> FlowResult<Vec<String>> {
    require_local(dir)?;
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(out);
    };
    let suffix_lower = suffix.to_ascii_lowercase();
    for entry in entries.flatten() {
        let path = entry.path();
        if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !fname.to_ascii_lowercase().ends_with(&suffix_lower) {
            continue;
        }
        let stem = &fname[..fname.len() - suffix.len()];
        if check_name(stem).is_err() {
            continue;
        }
        if require_local(&path).is_ok() {
            out.push(stem.to_string());
        }
    }
    out.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
    Ok(out)
}

fn write_temporary<F>(dir: &Path, write_fn: F) -> FlowResult<PathBuf>
where
    F: FnOnce(&mut File) -> FlowResult<()>,
{
    require_local(dir)?;
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let temp = dir.join(format!("tmp_{}_{}.tmp", pid, seq));
    let mut file = open_regular(&temp, Access::New)?;
    let res = write_fn(&mut file).and_then(|_| {
        file.sync_data()?;
        Ok(())
    });
    drop(file);
    if let Err(e) = res {
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
    Ok(temp)
}

pub fn atomic_write<F>(path: &Path, overwrite: bool, write_fn: F) -> FlowResult<()>
where
    F: FnOnce(&mut File) -> FlowResult<()>,
{
    require_local(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| FlowError::invalid("Invalid output path."))?;
    let temp = write_temporary(parent, write_fn)?;
    let res = platform::rename(&temp, path, overwrite);
    if let Err(e) = res {
        let _ = fs::remove_file(&temp);
        return Err(e.into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::ffi::{CStr, CString, OsStr};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};

    fn name(value: &OsStr) -> io::Result<CString> {
        CString::new(value.as_bytes()).map_err(io::Error::other)
    }

    fn open_at(dir: i32, leaf: &CStr, flags: i32) -> io::Result<File> {
        // SAFETY: leaf is NUL-terminated and lives until openat returns. Each
        // successfully opened descriptor is owned by exactly one File.
        let fd = unsafe {
            libc::openat(
                dir,
                leaf.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    // Pin each directory before using it, including in paths with missing
    // components. An earlier metadata check alone cannot stop link swaps.
    fn directory(path: &Path, create: bool) -> io::Result<File> {
        let flags = libc::O_PATH | libc::O_DIRECTORY;
        let mut current = open_at(libc::AT_FDCWD, c"/", flags)?;
        let mut parts = path.components();
        if parts.next() != Some(Component::RootDir) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        for part in parts {
            let Component::Normal(part) = part else {
                return Err(io::ErrorKind::InvalidInput.into());
            };
            let leaf = name(part)?;
            let dir = current.as_raw_fd();
            current = match open_at(dir, &leaf, flags) {
                Err(e) if create && e.kind() == io::ErrorKind::NotFound => {
                    // SAFETY: current and leaf remain live across mkdirat.
                    if unsafe { libc::mkdirat(dir, leaf.as_ptr(), 0o700) } != 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() != io::ErrorKind::AlreadyExists {
                            return Err(err);
                        }
                    }
                    open_at(dir, &leaf, flags)?
                }
                entry => entry?,
            };
        }
        Ok(current)
    }

    fn parent(path: &Path) -> io::Result<(File, CString)> {
        let folder = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let leaf = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        Ok((directory(folder, false)?, name(leaf)?))
    }

    pub fn create_dir_all(path: &Path) -> io::Result<()> {
        directory(path, true).map(drop)
    }

    pub fn open(path: &Path, access: Access) -> io::Result<File> {
        let (dir, leaf) = parent(path)?;
        let mode = match access {
            Access::Read => libc::O_RDONLY,
            Access::Private => libc::O_RDWR | libc::O_CREAT,
            Access::New => libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        };
        // A FIFO swapped in at the last moment must not block the agent.
        open_at(
            dir.as_raw_fd(),
            &leaf,
            mode | libc::O_NONBLOCK | libc::O_NOCTTY,
        )
    }

    pub fn single_link(file: &File) -> io::Result<bool> {
        Ok(file.metadata()?.nlink() == 1)
    }

    pub fn rename(src: &Path, dst: &Path, overwrite: bool) -> io::Result<()> {
        let (from, a) = parent(src)?;
        let (to, b) = parent(dst)?;
        let sync_dir =
            |dir: &File| open_at(dir.as_raw_fd(), c".", libc::O_RDONLY | libc::O_DIRECTORY);
        let to_sync = sync_dir(&to)?;
        let from_sync = (src.parent() != dst.parent())
            .then(|| sync_dir(&from))
            .transpose()?;
        let flags = if overwrite { 0 } else { libc::RENAME_NOREPLACE };
        // SAFETY: Both directory handles and NUL-terminated names remain live.
        // No copy or remove-then-rename fallback on unsupported filesystems.
        if unsafe {
            libc::renameat2(
                from.as_raw_fd(),
                a.as_ptr(),
                to.as_raw_fd(),
                b.as_ptr(),
                flags,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        to_sync.sync_all()?;
        if let Some(dir) = from_sync {
            dir.sync_all()?;
        }
        Ok(())
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    };
    use std::sync::OnceLock;
    use windows_sys::Win32::Storage::FileSystem::*;

    static RESTRICTED_ROOT: OnceLock<(PathBuf, File)> = OnceLock::new();

    pub fn restrict_to_attempt(attempt: &Path) -> io::Result<()> {
        if !attempt.is_absolute()
            || attempt.file_name().is_none()
            || attempt.components().any(|c| c == Component::ParentDir)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let guard = pin_folder(attempt)?;
        RESTRICTED_ROOT
            .set((attempt.to_path_buf(), guard))
            .map_err(|_| io::Error::from(io::ErrorKind::AlreadyExists))
    }

    pub fn prevalidated_ancestor(path: &Path) -> bool {
        RESTRICTED_ROOT
            .get()
            .is_some_and(|(root, _)| path != root && root.starts_with(path))
    }

    pub fn allowed_root(path: &Path, letter: u8) -> bool {
        if RESTRICTED_ROOT
            .get()
            .is_some_and(|(root, _)| !path.starts_with(root))
        {
            return false;
        }
        let root = [letter as u16, b':' as u16, b'\\' as u16, 0];
        // SAFETY: root is a NUL-terminated UTF-16 drive path.
        matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, 2 | 3 | 6) // removable, fixed, RAM disk
    }

    pub fn blocked(meta: &fs::Metadata) -> bool {
        meta.file_attributes() & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE) != 0
    }

    fn pin_folder(path: &Path) -> io::Result<File> {
        let dir = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        let meta = dir.metadata()?;
        if !meta.is_dir() || blocked(&meta) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(dir)
    }

    // Hold each ancestor without delete sharing until the file operation has
    // finished. A junction must not replace an already checked directory.
    fn pin_parents(path: &Path) -> io::Result<Vec<File>> {
        let mut guards = Vec::new();
        let mut current = PathBuf::new();
        for component in path
            .parent()
            .ok_or(io::ErrorKind::InvalidInput)?
            .components()
        {
            current.push(component);
            if !matches!(component, Component::Normal(_)) || prevalidated_ancestor(&current) {
                continue;
            }
            guards.push(pin_folder(&current)?);
        }
        Ok(guards)
    }

    pub fn create_dir_all(path: &Path) -> io::Result<()> {
        if path.is_dir() {
            return Ok(());
        }
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        if !parent.is_dir() {
            create_dir_all(parent)?;
        }
        let _guards = pin_parents(path)?;
        match fs::create_dir(path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
            result => result,
        }
    }

    pub fn open(path: &Path, access: Access) -> io::Result<File> {
        let _guards = pin_parents(path)?;
        let mut opts = OpenOptions::new();
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        match access {
            Access::Read => opts.read(true).share_mode(FILE_SHARE_READ),
            Access::Private => opts.read(true).write(true).create(true).share_mode(0),
            Access::New => opts.write(true).create_new(true).share_mode(0),
        };
        opts.open(path)
    }

    pub fn single_link(file: &File) -> io::Result<bool> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the borrowed handle and writable structure outlive the call.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(info.nNumberOfLinks == 1 && !blocked(&file.metadata()?))
    }

    pub fn rename(src: &Path, dst: &Path, overwrite: bool) -> io::Result<()> {
        let _from = pin_parents(src)?;
        let _to = pin_parents(dst)?;
        // Unlike Rust's std::fs APIs, MoveFileExW needs an explicit extended
        // path for long names. Add it only to validated local drive paths.
        let wide = |p: &Path| {
            let path: PathBuf = p.components().collect();
            std::ffi::OsStr::new(r"\\?\")
                .encode_wide()
                .chain(path.as_os_str().encode_wide())
                .chain([0])
                .collect::<Vec<u16>>()
        };
        let a = wide(src);
        let b = wide(dst);
        let mut flags = MOVEFILE_WRITE_THROUGH;
        if overwrite {
            flags |= MOVEFILE_REPLACE_EXISTING;
        }
        // SAFETY: a and b are NUL-terminated and live across MoveFileExW.
        // COPY_ALLOWED stays off, so a cross-volume operation fails closed.
        if unsafe { MoveFileExW(a.as_ptr(), b.as_ptr(), flags) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod platform {
    use super::*;
    pub use std::fs::create_dir_all;
    pub fn open(path: &Path, access: Access) -> io::Result<File> {
        match access {
            Access::Read => File::open(path),
            Access::Private => File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(path),
            Access::New => File::create_new(path),
        }
    }
    pub fn single_link(_file: &File) -> io::Result<bool> {
        Ok(true)
    }
    pub fn rename(src: &Path, dst: &Path, overwrite: bool) -> io::Result<()> {
        if overwrite {
            return fs::rename(src, dst);
        }
        fs::hard_link(src, dst)?;
        fs::remove_file(src)
    }
}
