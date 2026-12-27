//! Development only. Production authoring uses the offline design export in design.rs.
//! Matches pipecraft-agent's exact `PipeCraft/v1` wire format and `csv-v1` / `db-v1` policies.

use pipecraft_app::design::{
    private_setting, Design, sha256_hex, validate_for_agent, validate_for_agent_bundled, validate_id, Plan, RUNTIME_CSV,
    RUNTIME_DB,
};
use pipecraft_core::{
    git,
    workspace::{
        atomic_write, check_name, read_limited, require_local, Workspace, MAX_CONNECTION_BYTES,
        MAX_INPUT_BYTES, MAX_PROJECT_BYTES,
    },
};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fmt::Write as FmtWrite,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const MAX_TTL_SECONDS: u64 = 366 * 86400;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PublishMode {
    #[default]
    LocalDocker,
    #[serde(alias = "RemoteHttps")]
    LocalHttps,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublishSettings {
    pub mode: PublishMode,
    pub compose_file: String,
    pub console_url: String,
    pub ca_cert_path: String,
    pub provision_dir: String,
    pub tenant: String,
    pub environment: String,
    pub pool: String,
    pub binding: String,
    pub os: String,
    pub ttl_days: u64,
    pub enqueue_now: bool,
    pub pair_local_keys: bool,
    // Data transfer options must be selected locally for this publish.
    #[serde(skip)]
    pub sync_local_db_bindings: bool,
    #[serde(skip)]
    pub bundle_db_connections: bool,
}

impl Default for PublishSettings {
    fn default() -> Self {
        Self {
            mode: PublishMode::LocalDocker,
            compose_file: String::new(),
            console_url: "https://localhost:8443".into(),
            ca_cert_path: String::new(),
            provision_dir: String::new(),
            tenant: "demo".into(),
            environment: "qa".into(),
            pool: "default".into(),
            binding: "v1".into(),
            os: "any".into(),
            ttl_days: 30,
            enqueue_now: true,
            pair_local_keys: true,
            sync_local_db_bindings: false,
            bundle_db_connections: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PublishRequest {
    pub settings: PublishSettings,
    pub job_id: String,
    pub display_name: String,
    pub version: String,
    pub description: String,
    /// Only used in LocalHttps mode; never persisted to disk.
    pub operator_token: String,
    pub project_bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct PublishOutcome {
    pub digest: String,
    pub runtime: String,
    pub job_id: String,
    pub version: String,
    pub run_id: Option<String>,
    pub bundle_dir: PathBuf,
    pub versioned_file: Option<PathBuf>,
    pub console_url: String,
    pub inputs_staged: Vec<String>,
    pub db_bindings: Vec<String>,
    pub db_bindings_synced: Vec<String>,
    pub artifact_pushed: bool,
    pub keys_paired: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    tenant: String,
    environment: String,
    pool: String,
    binding: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    runtime: String,
    digest: String,
    inputs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    db_bindings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    connections_sha256: Option<String>,
    output: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    digest: String,
    scope: Scope,
    issued: u64,
    expires: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed<T> {
    record: T,
    signature: String,
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

fn random_hex(n: usize) -> Result<String, String> {
    let mut buf = vec![0u8; n];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| "OS random source unavailable.".to_string())?;
    Ok(hex_encode(&buf))
}

fn now_secs() -> Result<u64, String> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "System clock is before Unix epoch.".to_string())?
        .as_secs())
}

pub fn publish_dir(workspace: &Workspace) -> PathBuf {
    workspace.root.join(".publish")
}

pub fn load_settings(workspace: &Workspace) -> PublishSettings {
    let path = publish_dir(workspace).join("settings.json");
    let mut settings = read_limited(&path, 64 * 1024)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<PublishSettings>(&bytes).ok())
        .unwrap_or_default();
    if settings.compose_file.trim().is_empty() {
        if let Some(found) = detect_compose_file(workspace) {
            settings.compose_file = found.display().to_string();
        }
    }
    if settings.console_url.trim().is_empty() {
        settings.console_url = "https://localhost:8443".into();
    }
    if settings.ttl_days == 0 || settings.ttl_days > 365 {
        settings.ttl_days = 30;
    }
    settings
}

pub fn save_settings(workspace: &Workspace, settings: &PublishSettings) -> Result<(), String> {
    let dir = publish_dir(workspace);
    require_local(&dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&dir).map_err(|e| format!("Could not create .publish folder: {e}"))?;
    let bytes = serde_json::to_vec_pretty(settings).map_err(|e| e.to_string())?;
    atomic_write(&dir.join("settings.json"), true, |f| {
        f.write_all(&bytes)?;
        f.sync_all()?;
        Ok(())
    })
    .map_err(|e| format!("Could not save publish settings: {e}"))?;
    Ok(())
}

/// Look for `compose.yaml` next to Workspace or its parent folders (e.g. `PipeCraft-Rust/compose.yaml`).
pub fn detect_compose_file(workspace: &Workspace) -> Option<PathBuf> {
    let mut cur = Some(workspace.root.as_path());
    for _ in 0..4 {
        let dir = cur?;
        for name in ["compose.yaml", "docker-compose.yml", "compose.yml"] {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        cur = dir.parent();
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent();
        for _ in 0..4 {
            let dir = cur?;
            for name in ["compose.yaml", "docker-compose.yml", "compose.yml"] {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
            cur = dir.parent();
        }
    }
    None
}

pub fn slugify_id(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if (ch == '-' || ch == '_' || ch.is_whitespace() || ch == '.')
            && !out.is_empty()
            && !prev_dash
        {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 48 {
            break;
        }
    }
    while out.ends_with('-') || out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() || !out.as_bytes()[0].is_ascii_alphanumeric() {
        "job".into()
    } else {
        out
    }
}

pub fn next_version_label(current: &str) -> String {
    let t = current.trim();
    if let Some(num_str) = t.strip_prefix('v').or_else(|| t.strip_prefix('V')) {
        if let Ok(n) = num_str.parse::<u32>() {
            return format!("v{}", n.saturating_add(1));
        }
    }
    if let Ok(n) = t.parse::<u32>() {
        return format!("v{}", n.saturating_add(1));
    }
    "v2".into()
}

pub fn suggest_next_version(workspace: &Workspace, job_id: &str) -> String {
    let versions_dir = publish_dir(workspace).join("versions");
    let prefix = format!("{job_id}-v");
    let mut max_n: u32 = 0;
    if let Ok(entries) = fs::read_dir(&versions_dir) {
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if let Some(rest) = fname.strip_prefix(&prefix) {
                if let Some(num_str) = rest.strip_suffix(".flow.json") {
                    if let Ok(n) = num_str.parse::<u32>() {
                        max_n = max_n.max(n);
                    }
                }
            }
        }
    }
    if max_n > 0 {
        return format!("v{}", max_n.saturating_add(1));
    }
    // If an earlier unversioned release exists for this workspace, start versioned publishes at v2.
    let releases_dir = publish_dir(workspace).join("releases");
    if releases_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&releases_dir) {
            if entries.flatten().any(|e| e.path().is_dir()) {
                return "v2".into();
            }
        }
    }
    "v1".into()
}

fn stamp_project_version(project_bytes: &[u8], base_name: &str, version: &str) -> Result<Vec<u8>, String> {
    let ver = version.trim();
    if ver.is_empty() {
        return Ok(project_bytes.to_vec());
    }
    let ok = ver.len() <= 32
        && ver.as_bytes()[0].is_ascii_alphanumeric()
        && ver
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if !ok {
        return Err("Invalid version: use 1-32 letters, digits, '.', '-' or '_' (e.g. v2).".into());
    }
    let mut val: Value = serde_json::from_slice(project_bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(project_bytes))
        .map_err(|e| format!("Invalid project JSON: {e}"))?;
    if let Some(obj) = val.as_object_mut() {
        let stamped = format!("{} ({})", base_name.trim(), ver);
        obj.insert("name".into(), Value::String(stamped));
    }
    serde_json::to_vec_pretty(&val).map_err(|e| format!("Failed encoding versioned project: {e}"))
}

fn make_run_id(job_id: &str) -> Result<String, String> {
    let ts = now_secs()?;
    let rand = random_hex(2)?;
    let suffix = format!("-{ts}-{rand}");
    let max_prefix = 64usize.saturating_sub(suffix.len());
    let mut prefix: String = job_id.chars().take(max_prefix).collect();
    while prefix.ends_with('-') || prefix.ends_with('_') {
        prefix.pop();
    }
    if prefix.is_empty() {
        prefix = "run".into();
    }
    if prefix.starts_with("sched_") {
        prefix = format!("r{}", &prefix[1..]);
    }
    let id = format!("{prefix}{suffix}");
    validate_id(&id, "run ID")?;
    Ok(id)
}

// ---------------------------------------------------------------------------
// Two-key Ed25519 signing (exact PipeCraft/v1 wire format)
// ---------------------------------------------------------------------------

fn sign_record<T: Serialize>(
    domain: &str,
    record: T,
    key: &Ed25519KeyPair,
) -> Result<Signed<T>, String> {
    let message = serde_json::to_vec(&("PipeCraft/v1", domain, &record))
        .map_err(|e| format!("Failed to encode signing payload: {e}"))?;
    let signature = hex_encode(key.sign(&message).as_ref());
    Ok(Signed { record, signature })
}

fn load_or_create_key(dir: &Path, role: &str) -> Result<(Ed25519KeyPair, Vec<u8>), String> {
    let priv_path = dir.join(format!("{role}.key"));
    let pub_path = dir.join(format!("{role}.pub"));
    if priv_path.exists() {
        let bytes =
            read_limited(&priv_path, 512).map_err(|e| format!("Could not read {role}.key: {e}"))?;
        let kp = Ed25519KeyPair::from_pkcs8(&bytes)
            .map_err(|_| format!("Invalid Ed25519 signing key in {role}.key"))?;
        let pub_bytes = kp.public_key().as_ref().to_vec();
        if !pub_path.exists() {
            atomic_write(&pub_path, true, |f| {
                f.write_all(&pub_bytes)?;
                f.sync_all()?;
                Ok(())
            })
            .map_err(|e| format!("Could not write {role}.pub: {e}"))?;
        }
        return Ok((kp, pub_bytes));
    }
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| "Could not generate Ed25519 signing key.".to_string())?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| "Could not parse generated Ed25519 signing key.".to_string())?;
    let pub_bytes = kp.public_key().as_ref().to_vec();
    atomic_write(&priv_path, true, |f| {
        f.write_all(pkcs8.as_ref())?;
        f.sync_all()?;
        Ok(())
    })
    .map_err(|e| format!("Could not write {role}.key: {e}"))?;
    atomic_write(&pub_path, true, |f| {
        f.write_all(&pub_bytes)?;
        f.sync_all()?;
        Ok(())
    })
    .map_err(|e| format!("Could not write {role}.pub: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600));
    }
    Ok((kp, pub_bytes))
}

struct SignedBundle {
    digest: String,
    project_bytes: Vec<u8>,
    release_json: Vec<u8>,
    approval_json: Vec<u8>,
    connections_json: Option<Vec<u8>>,
    release_pub: Vec<u8>,
    approval_pub: Vec<u8>,
    bundle_dir: PathBuf,
    plan: Plan,
}

// Use a typed allowlist. Deserializing directly avoids decrypting DPAPI
// credentials. Passwords remain on the worker, even in the SQLite demo.
fn local_profile_metadata(workspace: &Workspace, name: &str) -> Result<Value, String> {
    check_name(name).map_err(|_| "Invalid DB connection binding.")?;
    let path = workspace.connections_dir().join(format!("{name}.db.json"));
    let raw = read_limited(&path, MAX_CONNECTION_BYTES)
        .map_err(|e| format!("Could not load local DB connection '{name}'. {e}"))?;
    let bytes = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw);
    let mut profile: pipecraft_core::database::DbProfile = serde_json::from_slice(bytes)
        .map_err(|_| "Invalid local DB connection.")?;
    profile.name = name.into();
    profile.validate().map_err(|e| e.to_string())?;
    if let Some(message) = check_dpapi_warning(name, bytes) {
        return Err(message);
    }
    if [&profile.name, &profile.host, &profile.driver, &profile.database, &profile.username, &profile.extra]
        .iter().any(|value| private_setting(value)) {
        return Err("Remove private paths and inline credentials from the DB profile before sharing its metadata.".into());
    }
    profile.protected_password.clear();
    serde_json::to_value(profile).map_err(|_| "Could not encode DB profile metadata.".into())
}

fn build_bundled_connections(workspace: &Workspace, bindings: &[String]) -> Result<Vec<u8>, String> {
    let mut map = serde_json::Map::new();
    for name in bindings {
        map.insert(name.clone(), local_profile_metadata(workspace, name)?);
    }
    serde_json::to_vec_pretty(&Value::Object(map))
        .map_err(|e| format!("Could not encode connections.json. {e}"))
}

fn build_signed_bundle(
    workspace: &Workspace,
    project_bytes: &[u8],
    scope: &Scope,
    ttl_seconds: u64,
    bundle_connections: bool,
) -> Result<SignedBundle, String> {
    let plan = if bundle_connections {
        validate_for_agent_bundled(project_bytes)?
    } else {
        validate_for_agent(project_bytes)?
    };
    let ttl = ttl_seconds.clamp(1, MAX_TTL_SECONDS);
    let keys_dir = publish_dir(workspace);
    if git::is_repository(&workspace.root) {
        git::ensure_gitignore(&workspace.root).map_err(|e| e.to_string())?;
    }
    require_local(&keys_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&keys_dir).map_err(|e| format!("Could not create .publish folder: {e}"))?;

    let (release_key, release_pub) = load_or_create_key(&keys_dir, "release")?;
    let (approval_key, approval_pub) = load_or_create_key(&keys_dir, "approval")?;
    if release_pub == approval_pub {
        return Err("Release and approval signing keys must be distinct.".into());
    }

    let connections_json = if bundle_connections && !plan.db_bindings.is_empty() {
        Some(build_bundled_connections(workspace, &plan.db_bindings)?)
    } else {
        None
    };
    let connections_sha256 = connections_json.as_deref().map(sha256_hex);

    let digest = sha256_hex(project_bytes);
    let manifest = Manifest {
        runtime: plan.runtime.clone(),
        digest: digest.clone(),
        inputs: plan.inputs.clone(),
        db_bindings: plan.db_bindings.clone(),
        connections_sha256,
        output: plan.output.clone(),
    };
    let signed_release = sign_record("release", manifest, &release_key)?;
    let release_json = serde_json::to_vec_pretty(&signed_release).map_err(|e| e.to_string())?;

    let issued = now_secs()?;
    let approval = Approval {
        digest: digest.clone(),
        scope: scope.clone(),
        issued,
        expires: issued + ttl,
    };
    let signed_approval = sign_record("deployment", approval, &approval_key)?;
    let approval_json = serde_json::to_vec_pretty(&signed_approval).map_err(|e| e.to_string())?;

    let bundle_dir = keys_dir.join("releases").join(&digest);
    fs::create_dir_all(&bundle_dir)
        .map_err(|e| format!("Could not create release bundle folder: {e}"))?;

    for (name, bytes) in [
        ("project.flow.json", project_bytes),
        ("release.json", release_json.as_slice()),
        ("approval.json", approval_json.as_slice()),
    ] {
        let target = bundle_dir.join(name);
        if name != "approval.json" && target.exists() {
            let existing = read_limited(&target, MAX_PROJECT_BYTES)
                .map_err(|e| format!("Could not read existing {name}: {e}"))?;
            if existing == bytes {
                continue;
            }
        }
        atomic_write(&target, true, |f| {
            f.write_all(bytes)?;
            f.sync_all()?;
            Ok(())
        })
        .map_err(|e| format!("Could not write {name}: {e}"))?;
    }
    if let Some(ref conn_bytes) = connections_json {
        let target = bundle_dir.join("connections.json");
        atomic_write(&target, true, |f| {
            f.write_all(conn_bytes)?;
            f.sync_all()?;
            Ok(())
        })
        .map_err(|e| format!("Could not write connections.json: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o600));
        }
    }

    Ok(SignedBundle {
        digest,
        project_bytes: project_bytes.to_vec(),
        release_json,
        approval_json,
        connections_json,
        release_pub,
        approval_pub,
        bundle_dir,
        plan,
    })
}

// ---------------------------------------------------------------------------
// Subprocess helper (Docker Compose)
// ---------------------------------------------------------------------------

fn new_cmd(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

// Pin every Compose command to a local socket. A Docker context can otherwise
// point at a remote daemon even when the Compose file itself is on this PC.
struct LocalCompose {
    file: PathBuf,
    host: String,
}

fn local_daemon(host: &str) -> bool {
    if cfg!(windows) {
        matches!(
        host.to_ascii_lowercase().as_str(),
        "npipe:////./pipe/docker_engine"
            | "npipe:////./pipe/dockerdesktoplinuxengine"
            | "npipe:////./pipe/dockerdesktopwindowsengine"
        )
    } else {
        host.starts_with("unix:///") && !host.starts_with("unix:////")
    }
}

fn resolve_local_docker_host() -> Result<String, String> {
    let host = match std::env::var("DOCKER_HOST") {
        Ok(host) if !host.is_empty() => host,
        _ => {
            let output = new_cmd("docker")
                .args([
                    "context",
                    "inspect",
                    "--format",
                    "{{.Endpoints.docker.Host}}",
                ])
                .stdin(Stdio::null())
                .output()
                .map_err(|_| "Could not inspect the local Docker context.")?;
            if !output.status.success() {
                return Err("Could not inspect the local Docker context.".into());
            }
            String::from_utf8_lossy(&output.stdout).trim().to_owned()
        }
    };
    if !local_daemon(&host) {
        return Err(
            "Select a local Docker socket for development or export the design to private Git."
                .into(),
        );
    }
    Ok(host)
}

impl LocalCompose {
    fn open(file: PathBuf) -> Result<Self, String> {
        require_local(&file).map_err(|e| e.to_string())?;
        let host = resolve_local_docker_host()?;
        Ok(Self { file, host })
    }
}

fn run_local_docker(host: &str, args: &[&str]) -> Result<String, String> {
    if !local_daemon(host) {
        return Err(
            "Select a local Docker socket for development or export the design to private Git."
                .into(),
        );
    }
    let output = new_cmd("docker")
        .env_remove("DOCKER_CONTEXT")
        .env("DOCKER_HOST", host)
        .arg("--host")
        .arg(host)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            format!("Could not run docker: {e}. Make sure Docker Desktop is installed and running.")
        })?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !output.status.success() {
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("exit code {:?}", output.status.code())
        };
        return Err(format!("docker failed: {detail}"));
    }
    Ok(stdout)
}

const KNOWN_COMPOSE_PROJECTS: &[&str] = &[
    "pipecraft",
    "pipecraft-enterprise",
    "pipecraft-production",
];

fn is_valid_container_id(id: &str) -> bool {
    (12..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn same_local_path(a: &Path, b: &Path) -> bool {
    if let (Ok(ca), Ok(cb)) = (a.canonicalize(), b.canonicalize()) {
        return ca == cb;
    }
    if cfg!(windows) {
        let norm = |p: &Path| {
            p.to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase()
        };
        norm(a) == norm(b)
    } else {
        a == b
    }
}

fn container_matches_compose_file(entry: &Value, compose_file: Option<&Path>) -> bool {
    let Some(target) = compose_file else {
        return false;
    };
    entry
        .get("Config")
        .and_then(|c| c.get("Labels"))
        .and_then(|l| l.get("com.docker.compose.project.config_files"))
        .and_then(Value::as_str)
        .is_some_and(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .any(|s| same_local_path(Path::new(s), target))
        })
}

fn is_pipecraft_console_cmd(entry: &Value) -> bool {
    let Some(config) = entry.get("Config") else {
        return false;
    };
    ["Entrypoint", "Cmd"].into_iter().any(|field| {
        config
            .get(field)
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().filter_map(Value::as_str).any(|arg| {
                    arg == "control_center.py"
                        || arg.ends_with("/control_center.py")
                        || arg.ends_with("\\control_center.py")
                })
            })
    })
}

fn container_publishes_loopback_port(entry: &Value, target_port: u16) -> bool {
    let Some(ports) = entry
        .get("NetworkSettings")
        .and_then(|n| n.get("Ports"))
        .and_then(Value::as_object)
    else {
        return false;
    };
    ports.iter().any(|(container_port, bindings)| {
        if !container_port.ends_with("/tcp") {
            return false;
        }
        bindings.as_array().is_some_and(|list| {
            list.iter().any(|b| {
                let ip = b.get("HostIp").and_then(Value::as_str).unwrap_or("");
                let host_port = b
                    .get("HostPort")
                    .and_then(Value::as_str)
                    .and_then(|p| p.parse::<u16>().ok());
                matches!(ip, "" | "127.0.0.1" | "::1" | "0.0.0.0" | "::")
                    && host_port == Some(target_port)
            })
        })
    })
}

fn select_console_container_id(
    inspect_json: &str,
    target_port: u16,
    preferred_compose: Option<&Path>,
) -> Option<String> {
    let entries: Vec<Value> = serde_json::from_str(inspect_json).ok()?;
    let mut fallback: Option<String> = None;
    for entry in &entries {
        if entry
            .get("State")
            .and_then(|s| s.get("Running"))
            .and_then(Value::as_bool)
            != Some(true)
        {
            continue;
        }
        let Some(id) = entry.get("Id").and_then(Value::as_str) else {
            continue;
        };
        if !is_valid_container_id(id) {
            continue;
        }
        let labels = entry.get("Config").and_then(|c| c.get("Labels"));
        if labels
            .and_then(|l| l.get("com.docker.compose.service"))
            .and_then(Value::as_str)
            != Some("console")
        {
            continue;
        }
        if !is_pipecraft_console_cmd(entry) {
            continue;
        }
        let project_ok = labels
            .and_then(|l| l.get("com.docker.compose.project"))
            .and_then(Value::as_str)
            .is_some_and(|p| KNOWN_COMPOSE_PROJECTS.contains(&p));
        let compose_match = container_matches_compose_file(entry, preferred_compose);
        if !project_ok && !compose_match {
            continue;
        }
        if !container_publishes_loopback_port(entry, target_port) {
            continue;
        }
        if compose_match {
            return Some(id.to_string());
        }
        if fallback.is_none() {
            fallback = Some(id.to_string());
        }
    }
    fallback
}

fn extract_dev_compose_file(inspect_json: &str) -> Option<PathBuf> {
    let entries: Vec<Value> = serde_json::from_str(inspect_json).ok()?;
    for entry in &entries {
        if entry
            .get("State")
            .and_then(|s| s.get("Running"))
            .and_then(Value::as_bool)
            != Some(true)
        {
            continue;
        }
        let Some(labels) = entry.get("Config").and_then(|c| c.get("Labels")) else {
            continue;
        };
        if labels
            .get("com.docker.compose.project")
            .and_then(Value::as_str)
            != Some("pipecraft")
            || labels
                .get("com.docker.compose.service")
                .and_then(Value::as_str)
                != Some("control")
        {
            continue;
        }
        if let Some(first) = labels
            .get("com.docker.compose.project.config_files")
            .and_then(Value::as_str)
            .and_then(|raw| raw.split(',').map(str::trim).find(|s| !s.is_empty()))
        {
            return Some(PathBuf::from(first));
        }
    }
    None
}

fn find_local_console_container(
    host: &str,
    target_port: u16,
    preferred_compose: Option<&Path>,
) -> Option<String> {
    let raw_ids = run_local_docker(
        host,
        &[
            "ps",
            "--quiet",
            "--no-trunc",
            "--filter",
            "status=running",
            "--filter",
            "label=com.docker.compose.service=console",
        ],
    )
    .ok()?;
    let ids: Vec<&str> = raw_ids
        .lines()
        .map(str::trim)
        .filter(|id| is_valid_container_id(id))
        .collect();
    if ids.is_empty() {
        return None;
    }
    let mut args = Vec::with_capacity(ids.len() + 1);
    args.push("inspect");
    args.extend(ids);
    let inspect_json = run_local_docker(host, &args).ok()?;
    select_console_container_id(&inspect_json, target_port, preferred_compose)
}

fn detect_running_dev_compose_file() -> Option<PathBuf> {
    let host = resolve_local_docker_host().ok()?;
    let raw_ids = run_local_docker(
        &host,
        &[
            "ps",
            "--quiet",
            "--no-trunc",
            "--filter",
            "status=running",
            "--filter",
            "label=com.docker.compose.project=pipecraft",
            "--filter",
            "label=com.docker.compose.service=control",
        ],
    )
    .ok()?;
    let ids: Vec<&str> = raw_ids
        .lines()
        .map(str::trim)
        .filter(|id| is_valid_container_id(id))
        .collect();
    if ids.is_empty() {
        return None;
    }
    let mut args = Vec::with_capacity(ids.len() + 1);
    args.push("inspect");
    args.extend(ids);
    let inspect_json = run_local_docker(&host, &args).ok()?;
    let path = extract_dev_compose_file(&inspect_json)?;
    if require_local(&path).is_ok() && path.is_file() {
        Some(path)
    } else {
        None
    }
}

fn run_docker_cmd(
    compose: &LocalCompose,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> Result<String, String> {
    let mut cmd = new_cmd("docker");
    cmd.env_remove("DOCKER_CONTEXT")
        .env("DOCKER_HOST", &compose.host)
        .arg("--host")
        .arg(&compose.host)
        .arg("compose")
        .arg("-f")
        .arg(&compose.file)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().map_err(|e| {
        format!(
            "Could not run docker compose: {e}. Make sure Docker Desktop is installed and running."
        )
    })?;
    if let Some(bytes) = stdin_bytes {
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(bytes)
                .map_err(|e| format!("Failed sending data to Docker container: {e}"))?;
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("Failed waiting for docker compose: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !output.status.success() {
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("exit code {:?}", output.status.code())
        };
        return Err(format!("docker compose failed: {detail}"));
    }
    Ok(stdout)
}

fn copy_bytes_to_agent(
    compose_file: &LocalCompose,
    dest: &str,
    bytes: &[u8],
) -> Result<(), String> {
    run_docker_cmd(
        compose_file,
        &[
            "exec",
            "-T",
            "agent",
            "sh",
            "-ec",
            "cat > \"$1\"",
            "--",
            dest,
        ],
        Some(bytes),
    )?;
    Ok(())
}

struct DeployResult {
    run_id: Option<String>,
    artifact_pushed: bool,
    keys_paired: bool,
    inputs_staged: Vec<String>,
    db_bindings_synced: Vec<String>,
}

fn check_dpapi_warning(name: &str, bytes: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(bytes).ok()?;
    let has_protected = v
        .get("protectedPassword")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let has_env = v
        .get("password_env")
        .or_else(|| v.get("passwordEnv"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if has_protected && !has_env {
        Some(format!(
            "Set password_env for '{name}' and provision the password on the worker before sharing the profile metadata."
        ))
    } else {
        None
    }
}

fn ensure_local_worker_keys(
    compose_path: &LocalCompose,
    bundle: &SignedBundle,
    pair_local_keys: bool,
    require_match: bool,
    progress: &mut dyn FnMut(&str),
) -> Result<bool, String> {
    progress("Checking worker signing key trust…");
    let rel_ok = run_docker_cmd(
        compose_path,
        &[
            "exec",
            "-T",
            "agent",
            "sh",
            "-ec",
            "cmp -s - /state/trust/release.pub",
        ],
        Some(&bundle.release_pub),
    )
    .is_ok();
    let app_ok = run_docker_cmd(
        compose_path,
        &[
            "exec",
            "-T",
            "agent",
            "sh",
            "-ec",
            "cmp -s - /state/trust/approval.pub",
        ],
        Some(&bundle.approval_pub),
    )
    .is_ok();

    if rel_ok && app_ok {
        return Ok(false);
    }
    if !pair_local_keys {
        if require_match {
            return Err(
                "Local Docker worker trusts different signing keys. Enable 'Pair Studio signing keys with local Docker worker' to authorize this Studio."
                    .into(),
            );
        }
        progress(
            "Note: local Docker worker trusts different signing keys (enable key pairing if this worker should verify the pulled db-v1 artifact).",
        );
        return Ok(false);
    }

    progress("Pairing Studio signing keys with local Docker worker…");
    copy_bytes_to_agent(
        compose_path,
        "/state/trust/.release.pub.new",
        &bundle.release_pub,
    )?;
    copy_bytes_to_agent(
        compose_path,
        "/state/trust/.approval.pub.new",
        &bundle.approval_pub,
    )?;
    run_docker_cmd(
        compose_path,
        &[
            "exec",
            "-T",
            "agent",
            "sh",
            "-ec",
            "chmod 600 /state/trust/.release.pub.new /state/trust/.approval.pub.new && mv -f /state/trust/.release.pub.new /state/trust/release.pub && mv -f /state/trust/.approval.pub.new /state/trust/approval.pub",
        ],
        None,
    )?;
    Ok(true)
}

fn sync_local_db_connections_to_agent(
    workspace: &Workspace,
    compose_path: &LocalCompose,
    bindings: &[String],
    progress: &mut dyn FnMut(&str),
) -> Result<Vec<String>, String> {
    if bindings.is_empty() {
        return Ok(Vec::new());
    }
    run_docker_cmd(
        compose_path,
        &["exec", "-T", "agent", "mkdir", "-p", "/state/connections"],
        None,
    )?;
    let mut synced = Vec::with_capacity(bindings.len());
    for name in bindings {
        let bytes = serde_json::to_vec_pretty(&local_profile_metadata(workspace, name)?)
            .map_err(|_| "Could not encode DB profile metadata.")?;
        let tmp_remote = format!("/state/connections/.pc-conn-{}.tmp", random_hex(6)?);
        let dst_remote = format!("/state/connections/{name}.db.json");
        progress(&format!(
            "Dev sync: binding local DB connection '{name}' to /state/connections/{name}.db.json (0600)…"
        ));
        let copy_res = (|| -> Result<(), String> {
            copy_bytes_to_agent(compose_path, &tmp_remote, &bytes)?;
            run_docker_cmd(
                compose_path,
                &[
                    "exec",
                    "-T",
                    "agent",
                    "sh",
                    "-ec",
                    "chmod 600 \"$1\" && mv -f \"$1\" \"$2\"",
                    "--",
                    &tmp_remote,
                    &dst_remote,
                ],
                None,
            )?;
            Ok(())
        })();
        if let Err(err) = copy_res {
            let _ = run_docker_cmd(
                compose_path,
                &["exec", "-T", "agent", "rm", "-f", &tmp_remote],
                None,
            );
            return Err(err);
        }
        synced.push(name.clone());
    }
    Ok(synced)
}

fn deploy_local_docker(
    workspace: &Workspace,
    req: &PublishRequest,
    bundle: &SignedBundle,
    scope: &Scope,
    progress: &mut dyn FnMut(&str),
) -> Result<DeployResult, String> {
    let compose_path = if req.settings.compose_file.trim().is_empty() {
        detect_compose_file(workspace)
            .or_else(detect_running_dev_compose_file)
            .ok_or_else(|| {
                "Could not locate compose.yaml. Select it in Settings or switch to a local HTTPS console.".to_string()
            })?
    } else {
        PathBuf::from(req.settings.compose_file.trim())
    };
    if !compose_path.is_file() {
        return Err(format!(
            "Compose file not found: {}",
            compose_path.display()
        ));
    }

    let compose_path = LocalCompose::open(compose_path)?;
    let is_csv = bundle.plan.runtime == RUNTIME_CSV;
    let sync_db = !is_csv && req.settings.sync_local_db_bindings;
    progress("Checking local Docker Compose services…");
    let running = run_docker_cmd(
        &compose_path,
        &["ps", "--status", "running", "--services"],
        None,
    )?;
    if !running.lines().any(|l| l.trim() == "control") {
        return Err(
            "Docker service 'control' is not running. Start the stack with: docker compose up -d --wait"
                .into(),
        );
    }
    run_docker_cmd(
        &compose_path,
        &["exec", "-T", "control", "test", "-f", "/control/control.db"],
        None,
    )
    .map_err(|_| {
        "The local SQLite development stack is required. For enterprise use Export design."
    })?;
    if (is_csv || sync_db) && !running.lines().any(|l| l.trim() == "agent") {
        return Err(
            "Docker service 'agent' is not running. Start the stack with: docker compose up -d --wait"
                .into(),
        );
    }

    let mut payload = json!({
        "name": req.display_name.trim(),
        "version": req.version.trim(),
        "project_flow_json": String::from_utf8_lossy(&bundle.project_bytes),
        "release_json": String::from_utf8_lossy(&bundle.release_json),
        "approval_json": String::from_utf8_lossy(&bundle.approval_json),
    });
    if let Some(ref conn_bytes) = bundle.connections_json {
        payload["connections_json"] = Value::String(String::from_utf8_lossy(conn_bytes).into_owned());
        progress("Sending signed artifact and profile metadata to the local SQLite registry…");
    } else {
        progress("Pushing signed artifact to Control Center registry…");
    }
    let artifact_payload = serde_json::to_vec(&payload)
        .map_err(|e| format!("Failed encoding artifact payload: {e}"))?;
    let mut push_args = vec![
        "exec",
        "-T",
        "control",
        "python",
        "-B",
        "control.py",
        "--db",
        "/control/control.db",
        "push-artifact",
        "--stdin",
        "--name",
        req.display_name.trim(),
    ];
    let ver_trimmed = req.version.trim();
    if !ver_trimmed.is_empty() {
        push_args.push("--version");
        push_args.push(ver_trimmed);
    }
    run_docker_cmd(&compose_path, &push_args, Some(&artifact_payload))?;
    let artifact_pushed = true;

    let mut keys_paired = false;
    let mut staged = Vec::new();
    let mut db_bindings_synced = Vec::new();

    if is_csv {
        keys_paired = ensure_local_worker_keys(
            &compose_path,
            bundle,
            req.settings.pair_local_keys,
            true,
            progress,
        )?;

        // Install release bundle into the agent using its real `install-release` command.
        let tmp_dir = format!("/tmp/.pc-pub-{}", random_hex(6)?);
        let install_res = (|| -> Result<Vec<String>, String> {
            run_docker_cmd(
                &compose_path,
                &["exec", "-T", "agent", "mkdir", "-p", &tmp_dir],
                None,
            )?;

            progress("Uploading signed release bundle to worker…");
            copy_bytes_to_agent(
                &compose_path,
                &format!("{tmp_dir}/project.flow.json"),
                &bundle.project_bytes,
            )?;
            copy_bytes_to_agent(
                &compose_path,
                &format!("{tmp_dir}/release.json"),
                &bundle.release_json,
            )?;
            copy_bytes_to_agent(
                &compose_path,
                &format!("{tmp_dir}/approval.json"),
                &bundle.approval_json,
            )?;

            progress("Installing & verifying release on worker…");
            run_docker_cmd(
                &compose_path,
                &[
                    "exec",
                    "-T",
                    "agent",
                    "pipecraft-agent",
                    "install-release",
                    "--config",
                    "/state/agent.json",
                    "--digest",
                    &bundle.digest,
                    "--from",
                    &tmp_dir,
                ],
                None,
            )?;

            // Stage referenced CSV inputs from Workspace\Input.
            let mut csv_staged = Vec::new();
            for name in &bundle.plan.inputs {
                let local_input = workspace.input_dir().join(name);
                if !local_input.is_file() {
                    return Err(format!(
                        "Missing input CSV '{}' in Workspace\\Input. Add it there before publishing.",
                        name
                    ));
                }
                let bytes = read_limited(&local_input, MAX_INPUT_BYTES)
                    .map_err(|e| format!("Could not read input '{name}': {e}"))?;
                progress(&format!("Staging input CSV: {name}…"));
                let remote_csv = format!("{tmp_dir}/{name}");
                copy_bytes_to_agent(&compose_path, &remote_csv, &bytes)?;
                run_docker_cmd(
                    &compose_path,
                    &[
                        "exec",
                        "-T",
                        "agent",
                        "pipecraft-agent",
                        "stage-input",
                        "--config",
                        "/state/agent.json",
                        "--input",
                        &remote_csv,
                    ],
                    None,
                )?;
                csv_staged.push(name.clone());
            }

            // Confirm the worker verifies the installed release, signature, scope & binding.
            run_docker_cmd(
                &compose_path,
                &[
                    "exec",
                    "-T",
                    "agent",
                    "pipecraft-agent",
                    "check",
                    "--config",
                    "/state/agent.json",
                    "--digest",
                    &bundle.digest,
                ],
                None,
            )?;
            Ok(csv_staged)
        })();

        let _ = run_docker_cmd(
            &compose_path,
            &["exec", "-T", "agent", "rm", "-rf", &tmp_dir],
            None,
        );
        staged = install_res?;
    } else if bundle.connections_json.is_some() {
        keys_paired = ensure_local_worker_keys(
            &compose_path,
            bundle,
            req.settings.pair_local_keys,
            false,
            progress,
        )?;
        progress(&format!(
            "Artifact runtime is db-v1 with bundled connections ({}) — worker will pull & run like local.",
            bundle.plan.db_bindings.join(", ")
        ));
    } else if sync_db {
        keys_paired = ensure_local_worker_keys(
            &compose_path,
            bundle,
            req.settings.pair_local_keys,
            false,
            progress,
        )?;
        db_bindings_synced = sync_local_db_connections_to_agent(
            workspace,
            &compose_path,
            &bundle.plan.db_bindings,
            progress,
        )?;
    } else {
        progress(&format!(
            "Artifact runtime is db-v1 (logical bindings: {}) — no credentials sent to registry or worker.",
            bundle.plan.db_bindings.join(", ")
        ));
    }

    progress("Registering job in Control Center…");
    let mut reg_args = vec![
        "exec",
        "-T",
        "control",
        "python",
        "-B",
        "control.py",
        "--db",
        "/control/control.db",
        "register-job",
        "--job-id",
        &req.job_id,
        "--name",
        req.display_name.trim(),
        "--digest",
        &bundle.digest,
        "--tenant",
        &scope.tenant,
        "--environment",
        &scope.environment,
        "--pool",
        &scope.pool,
        "--binding",
        &scope.binding,
        "--os",
        &req.settings.os,
    ];
    let desc = req.description.trim();
    if !desc.is_empty() {
        reg_args.push("--description");
        reg_args.push(desc);
    }
    run_docker_cmd(&compose_path, &reg_args, None)?;

    let run_id = if req.settings.enqueue_now {
        let rid = make_run_id(&req.job_id)?;
        progress(&format!("Enqueueing run {rid}…"));
        run_docker_cmd(
            &compose_path,
            &[
                "exec",
                "-T",
                "control",
                "python",
                "-B",
                "control.py",
                "--db",
                "/control/control.db",
                "enqueue",
                "--run-id",
                &rid,
                "--digest",
                &bundle.digest,
                "--tenant",
                &scope.tenant,
                "--environment",
                &scope.environment,
                "--pool",
                &scope.pool,
                "--binding",
                &scope.binding,
                "--os",
                &req.settings.os,
            ],
            None,
        )?;
        Some(rid)
    } else {
        None
    };

    Ok(DeployResult {
        run_id,
        artifact_pushed,
        keys_paired,
        inputs_staged: staged,
        db_bindings_synced,
    })
}

pub(crate) fn format_error_chain(err: &dyn std::error::Error) -> String {
    let mut out = err.to_string();
    let mut cur = err.source();
    while let Some(src) = cur {
        let msg = src.to_string();
        if !msg.is_empty() && !out.contains(&msg) {
            out.push_str(" — ");
            out.push_str(&msg);
        }
        cur = src.source();
    }
    out
}

pub(crate) fn dev_console(raw: &str) -> Result<reqwest::Url, String> {
    const LOCAL_ONLY: &str = "Enter a loopback console URL such as https://localhost:8443. For enterprise use Export design.";
    let url = reqwest::Url::parse(raw.trim()).map_err(|_| LOCAL_ONLY)?;
    if !matches!(url.scheme(), "https" | "http")
        || !matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.fragment().is_some()
        || url.query().is_some()
        || raw.contains(['@', '\\'])
        || raw.chars().any(char::is_control)
    {
        return Err(LOCAL_ONLY.into());
    }
    Ok(url)
}

pub(crate) fn load_local_compose_ca(
    workspace: &Workspace,
    console_url: &str,
    compose_file: &str,
) -> Option<Vec<u8>> {
    let url = dev_console(console_url).ok()?;
    let target_port = url.port_or_known_default()?;
    let host = resolve_local_docker_host().ok()?;
    let preferred_compose = if compose_file.trim().is_empty() {
        detect_compose_file(workspace)
    } else {
        Some(PathBuf::from(compose_file.trim()))
    };
    if let Some(container_id) =
        find_local_console_container(&host, target_port, preferred_compose.as_deref())
    {
        let out = run_local_docker(&host, &["exec", &container_id, "cat", "/control/ca.pem"])
            .ok()?;
        return out
            .contains("-----BEGIN CERTIFICATE-----")
            .then(|| out.into_bytes());
    }
    if let Some(path) = preferred_compose.filter(|p| p.is_file()) {
        let target = LocalCompose::open(path).ok()?;
        let out = run_docker_cmd(
            &target,
            &["exec", "-T", "console", "cat", "/control/ca.pem"],
            None,
        )
        .ok()?;
        if out.contains("-----BEGIN CERTIFICATE-----") {
            return Some(out.into_bytes());
        }
    }
    None
}

fn deploy_local_https(
    workspace: &Workspace,
    req: &PublishRequest,
    bundle: &SignedBundle,
    scope: &Scope,
    progress: &mut dyn FnMut(&str),
) -> Result<DeployResult, String> {
    let url = dev_console(&req.settings.console_url)?;
    let base_url = url.as_str().trim_end_matches('/');
    let token = req.operator_token.trim();
    if !(16..=256).contains(&token.len()) || !token.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err("Enter a valid operator token (16-256 visible ASCII characters).".into());
    }

    let mut builder = reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve("localhost", std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
        .timeout(Duration::from_secs(20))
        .https_only(base_url.starts_with("https://"))
        .tls_built_in_root_certs(false);
    let ca_path = req.settings.ca_cert_path.trim();
    if !ca_path.is_empty() {
        let pem = read_limited(Path::new(ca_path), 128 * 1024)
            .map_err(|e| format!("Could not read CA certificate: {e}"))?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .map_err(|e| format!("Invalid CA certificate PEM: {e}"))?;
        builder = builder.add_root_certificate(cert);
    } else if base_url.starts_with("https://") {
        if let Some(pem) = load_local_compose_ca(workspace, base_url, &req.settings.compose_file) {
            progress("Loaded local Docker Compose CA certificate for HTTPS verification…");
            let cert = reqwest::Certificate::from_pem(&pem)
                .map_err(|e| format!("Invalid local Docker CA certificate: {e}"))?;
            builder = builder.add_root_certificate(cert);
        } else {
            return Err(
                    "No CA certificate provided and could not read /control/ca.pem from local Docker Compose. Provide a CA cert PEM path or switch Target to 'Local Docker Compose'."
                        .into(),
                );
        }
    }
    let client = builder
        .build()
        .map_err(|e| format!("Could not initialize HTTPS client: {e}"))?;

    // A local port can also front an enterprise control plane. Probe the
    // development-only endpoint before copying any private data.
    let response = client
        .get(format!("{base_url}/api/artifacts"))
        .bearer_auth(token)
        .send()
        .map_err(|e| {
            format!(
                "Development console check failed. {}",
                format_error_chain(&e)
            )
        })?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(format!("Development console check failed (HTTP {}). Check the token or use Export design for enterprise.", response.status()));
    }
    let catalog: Value = serde_json::from_reader(response.take(4 * 1024 * 1024))
        .map_err(|_| "Cannot identify the local development console.")?;
    if catalog["private_registry"] != false || !catalog["artifacts"].is_array() {
        return Err("Expected the local development registry.".into());
    }

    // Optional: copy bundle & inputs into a worker provision folder.
    let mut staged = Vec::new();
    let prov = req.settings.provision_dir.trim();
    if !prov.is_empty() {
        let prov_path = PathBuf::from(prov);
        require_local(&prov_path).map_err(|e| e.to_string())?;
        let rel_dest = prov_path.join("releases").join(&bundle.digest);
        require_local(&rel_dest).map_err(|e| e.to_string())?;
        progress("Copying signed release bundle to worker provision folder…");
        fs::create_dir_all(&rel_dest)
            .map_err(|e| format!("Could not create provision release directory: {e}"))?;
        for (name, bytes) in [
            ("project.flow.json", bundle.project_bytes.as_slice()),
            ("release.json", bundle.release_json.as_slice()),
            ("approval.json", bundle.approval_json.as_slice()),
        ] {
            atomic_write(&rel_dest.join(name), true, |f| {
                f.write_all(bytes)?;
                f.sync_all()?;
                Ok(())
            })
            .map_err(|e| format!("Could not copy {name}: {e}"))?;
        }
        if !bundle.plan.inputs.is_empty() {
            let input_dest = prov_path.join("input");
            require_local(&input_dest).map_err(|e| e.to_string())?;
            fs::create_dir_all(&input_dest)
                .map_err(|e| format!("Could not create provision input directory: {e}"))?;
            for name in &bundle.plan.inputs {
                let src = workspace.input_dir().join(name);
                if !src.is_file() {
                    return Err(format!("Missing input CSV '{}' in Workspace\\Input.", name));
                }
                let bytes = read_limited(&src, MAX_INPUT_BYTES)
                    .map_err(|e| format!("Could not read input '{name}': {e}"))?;
                atomic_write(&input_dest.join(name), true, |f| {
                    f.write_all(&bytes)?;
                    f.sync_all()?;
                    Ok(())
                })
                .map_err(|e| format!("Could not copy input '{name}': {e}"))?;
                staged.push(name.clone());
            }
        }
    }

    // Step 1: Push the immutable portable artifact to the Control Center Artifact Registry FIRST.
    let mut payload = json!({
        "name": req.display_name.trim(),
        "version": req.version.trim(),
        "project_flow_json": String::from_utf8_lossy(&bundle.project_bytes),
        "release_json": String::from_utf8_lossy(&bundle.release_json),
        "approval_json": String::from_utf8_lossy(&bundle.approval_json),
    });
    if let Some(ref conn_bytes) = bundle.connections_json {
        payload["connections_json"] = Value::String(String::from_utf8_lossy(conn_bytes).into_owned());
        progress("Sending signed artifact and profile metadata to the local SQLite registry…");
    } else {
        progress("Pushing signed artifact to Control Center registry…");
    }
    let art_resp = client
        .post(format!("{base_url}/api/artifacts"))
        .bearer_auth(token)
        .json(&payload)
        .send()
        .map_err(|e| format!("Artifact push failed: {}", format_error_chain(&e)))?;
    if !art_resp.status().is_success() {
        let status = art_resp.status();
        let body = art_resp.text().unwrap_or_default();
        return Err(format!("Push artifact failed (HTTP {status}): {body}"));
    }
    let artifact_pushed = true;

    progress("Registering job via Control Center API…");
    let job_resp = client
        .post(format!("{base_url}/api/jobs"))
        .bearer_auth(token)
        .json(&json!({
            "job_id": req.job_id,
            "name": req.display_name.trim(),
            "description": req.description.trim(),
            "digest": bundle.digest,
            "tenant": scope.tenant,
            "environment": scope.environment,
            "pool": scope.pool,
            "binding": scope.binding,
            "os": req.settings.os,
        }))
        .send()
        .map_err(|e| format!("Control Center request failed: {}", format_error_chain(&e)))?;
    if !job_resp.status().is_success() {
        let status = job_resp.status();
        let body = job_resp.text().unwrap_or_default();
        return Err(format!("Register job failed (HTTP {status}): {body}"));
    }

    let run_id = if req.settings.enqueue_now {
        let rid = make_run_id(&req.job_id)?;
        progress(&format!("Enqueueing run {rid}…"));
        let run_resp = client
            .post(format!("{base_url}/api/runs/enqueue"))
            .bearer_auth(token)
            .json(&json!({
                "run_id": rid,
                "job_id": req.job_id,
                "digest": bundle.digest,
                "tenant": scope.tenant,
                "environment": scope.environment,
                "pool": scope.pool,
                "binding": scope.binding,
                "os": req.settings.os,
            }))
            .send()
            .map_err(|e| format!("Enqueue run request failed: {}", format_error_chain(&e)))?;
        if !run_resp.status().is_success() {
            let status = run_resp.status();
            let body = run_resp.text().unwrap_or_default();
            return Err(format!("Enqueue run failed (HTTP {status}): {body}"));
        }
        Some(rid)
    } else {
        None
    };

    Ok(DeployResult {
        run_id,
        artifact_pushed,
        keys_paired: false,
        inputs_staged: staged,
        db_bindings_synced: Vec::new(),
    })
}

pub fn execute_publish(
    workspace: &Workspace,
    req: PublishRequest,
    mut progress: impl FnMut(&str),
) -> Result<PublishOutcome, String> {
    let mut log = |msg: &str| {
        progress(msg);
    };

    validate_id(&req.job_id, "job ID")?;
    let name = req.display_name.trim();
    if name.is_empty() || name.len() > 120 {
        return Err("Display name must be between 1 and 120 characters.".into());
    }
    if req.description.trim().len() > 400 {
        return Err("Description must be 400 characters or fewer.".into());
    }
    let scope = Scope {
        tenant: req.settings.tenant.trim().to_string(),
        environment: req.settings.environment.trim().to_string(),
        pool: req.settings.pool.trim().to_string(),
        binding: req.settings.binding.trim().to_string(),
    };
    validate_id(&scope.tenant, "tenant")?;
    validate_id(&scope.environment, "environment")?;
    validate_id(&scope.pool, "pool")?;
    validate_id(&scope.binding, "binding")?;
    if !matches!(req.settings.os.as_str(), "any" | "windows" | "linux") {
        return Err("Target OS must be 'any', 'windows', or 'linux'.".into());
    }

    // Reject stale remote settings before saving, signing or copying any data.
    let console_url = match req.settings.mode {
        PublishMode::LocalHttps => dev_console(&req.settings.console_url)?,
        PublishMode::LocalDocker => dev_console(&req.settings.console_url)
            .or_else(|_| dev_console("https://localhost:8443"))?,
    };
    let mut stored = req.settings.clone();
    stored.console_url = console_url.as_str().trim_end_matches('/').to_owned();
    save_settings(workspace, &stored)?;

    log("Validating flow and signing portable artifact…");
    let version = req.version.trim().to_string();
    if private_setting(name) || private_setting(&req.description) {
        return Err("Remove paths and credentials from the job name and description.".into());
    }
    let design = Design::for_local_development(
        &req.project_bytes, &req.job_id, req.settings.bundle_db_connections,
    )?;
    let versioned_bytes = stamp_project_version(design.as_bytes(), name, &version)?;
    let ttl_secs = req.settings.ttl_days.clamp(1, 365) * 86400;
    let bundle = build_signed_bundle(
        workspace,
        &versioned_bytes,
        &scope,
        ttl_secs,
        req.settings.bundle_db_connections,
    )?;

    // Save a human-readable versioned copy under Workspace\.publish\versions\<job_id>-<version>.flow.json.
    let versioned_file = if !version.is_empty() {
        let versions_dir = publish_dir(workspace).join("versions");
        fs::create_dir_all(&versions_dir)
            .map_err(|e| format!("Could not create versions folder: {e}"))?;
        let path = versions_dir.join(format!("{}-{}.flow.json", req.job_id, version));
        atomic_write(&path, true, |f| {
            f.write_all(&versioned_bytes)?;
            f.sync_all()?;
            Ok(())
        })
        .map_err(|e| format!("Could not write versioned flow copy: {e}"))?;
        Some(path)
    } else {
        None
    };

    let deployed = match req.settings.mode {
        PublishMode::LocalDocker => {
            deploy_local_docker(workspace, &req, &bundle, &scope, &mut log)?
        }
        PublishMode::LocalHttps => deploy_local_https(workspace, &req, &bundle, &scope, &mut log)?,
    };

    if bundle.plan.runtime == RUNTIME_DB {
        if deployed.run_id.is_some() {
            log("Done. Portable db-v1 artifact pushed, job registered, and run enqueued for db-v1 workers.");
        } else {
            log("Done. Portable db-v1 artifact pushed & job registered (ready for Windows/Linux db-v1 workers).");
        }
    } else {
        log("Done. Artifact pushed, deployed, and job published to Control Center.");
    }
    Ok(PublishOutcome {
        digest: bundle.digest,
        runtime: bundle.plan.runtime,
        job_id: req.job_id,
        version,
        run_id: deployed.run_id,
        bundle_dir: bundle.bundle_dir,
        versioned_file,
        console_url: console_url.to_string(),
        inputs_staged: deployed.inputs_staged,
        db_bindings: bundle.plan.db_bindings,
        db_bindings_synced: deployed.db_bindings_synced,
        artifact_pushed: deployed.artifact_pushed,
        keys_paired: deployed.keys_paired,
    })
}

pub fn open_url_in_browser(url: &str) {
    if dev_console(url).is_err() {
        return;
    }
    #[cfg(windows)]
    {
        let _ = Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pipecraft_core::project::Project;
    use ring::signature;

    fn verify_signed<T: Serialize>(domain: &str, signed: &Signed<T>, pub_key: &[u8]) {
        let msg = serde_json::to_vec(&("PipeCraft/v1", domain, &signed.record)).unwrap();
        let mut sig = [0u8; 64];
        for i in 0..64 {
            sig[i] = u8::from_str_radix(&signed.signature[i * 2..i * 2 + 2], 16).unwrap();
        }
        signature::UnparsedPublicKey::new(&signature::ED25519, pub_key)
            .verify(&msg, &sig)
            .expect("signature must verify under PipeCraft/v1 domain");
    }

    #[test]
    fn dev_publish_rejects_remote_hosts_and_stale_binding_flags() {
        for url in ["https://example.org", "https://localhost.example.org", "https://localhost:8443@example.org",
                    "http://127.0.0.1.example.org", "http://127.0.0.1/path", "http://[::1]?proxy=x"] {
            assert!(dev_console(url).is_err(), "{url}");
        }
        assert!(dev_console("https://localhost:8443/").is_ok());
        assert!(dev_console("http://[::1]:8443").is_ok());
        for remote in ["tcp://example.org:2375", "ssh://remote", "npipe:////remote/pipe/docker_engine"] {
            assert!(!local_daemon(remote));
        }
        let mut raw = serde_json::to_value(PublishSettings::default()).unwrap();
        raw["bundle_db_connections"] = json!(true);
        raw["sync_local_db_bindings"] = json!(true);
        let restored: PublishSettings = serde_json::from_value(raw).unwrap();
        assert!(!restored.sync_local_db_bindings && !restored.bundle_db_connections);
    }

    #[test]
    fn local_metadata_never_copies_passwords_or_unrecognized_fields() {
        let dir = std::env::temp_dir().join(format!("pc-metadata-test-{}", random_hex(6).unwrap()));
        let ws = Workspace::open(&dir).unwrap();
        let file = ws.connections_dir().join("local.db.json");
        let mut conn = json!({"name":"local","provider":"PostgreSQL","host":"pg",
            "password":"DONOTCOPY","protectedPassword":"DONOTCOPY","extra_data":"DONOTCOPY"});
        fs::write(&file, conn.to_string()).unwrap();
        assert!(local_profile_metadata(&ws, "local").is_err());
        conn["passwordEnv"] = json!("PGPASS");
        fs::write(&file, conn.to_string()).unwrap();
        let raw = build_bundled_connections(&ws, &["local".into()]).unwrap();
        let encoded = String::from_utf8(raw).unwrap();
        assert!(!encoded.contains("DONOTCOPY"));
        assert!(encoded.contains("PGPASS"));
        conn["extra"] = json!("SSLmode=require;PWD=DONOTCOPY");
        fs::write(&file, conn.to_string()).unwrap();
        assert!(local_profile_metadata(&ws, "local").is_err());
        drop(ws);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn slugify_and_validate() {
        assert_eq!(slugify_id("My Orders Flow.v2!"), "my-orders-flow-v2");
        assert_eq!(slugify_id("___"), "job");
        assert!(validate_id("orders-2026_1", "job ID").is_ok());
        assert!(validate_id("CON", "job ID").is_err());
        assert!(validate_id("BadCap", "job ID").is_err());
    }

    #[test]
    fn bundle_matches_pipecraft_v1_signatures() {
        let dir =
            std::env::temp_dir().join(format!("pipecraft-pub-test-{}", random_hex(6).unwrap()));
        let ws = Workspace::open(&dir).unwrap();
        let fixture = include_bytes!("../../pipecraft-agent/fixtures/orders/project.flow.json");
        let scope = Scope {
            tenant: "demo".into(),
            environment: "qa".into(),
            pool: "default".into(),
            binding: "v1".into(),
        };
        let bundle = build_signed_bundle(&ws, fixture, &scope, 3600, false).unwrap();
        assert_ne!(bundle.release_pub, bundle.approval_pub);
        let rel: Signed<Manifest> = serde_json::from_slice(&bundle.release_json).unwrap();
        let app: Signed<Approval> = serde_json::from_slice(&bundle.approval_json).unwrap();
        verify_signed("release", &rel, &bundle.release_pub);
        verify_signed("deployment", &app, &bundle.approval_pub);
        assert_eq!(rel.record.digest, bundle.digest);
        assert_eq!(app.record.digest, bundle.digest);
        assert_eq!(app.record.scope, scope);
        assert!(bundle.bundle_dir.join("project.flow.json").is_file());
        assert!(bundle.bundle_dir.join("release.json").is_file());
        assert!(bundle.bundle_dir.join("approval.json").is_file());
        drop(ws);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_tsv_output_and_db_steps() {
        let project = Project {
            version: 2,
            name: "bad".into(),
            steps: vec![
                pipecraft_core::project::Step {
                    id: "sample".into(),
                    values: vec![],
                    key: "a".into(),
                    x: 0.0,
                    y: 0.0,
                    label: None,
                },
                pipecraft_core::project::Step {
                    id: "write".into(),
                    values: vec!["out".into(), "TSV".into()],
                    key: "b".into(),
                    x: 100.0,
                    y: 0.0,
                    label: None,
                },
            ],
            links: vec![pipecraft_core::graph::Link {
                from: "a".into(),
                to: "b".into(),
                port: 0,
                reject: false,
                name: None,
            }],
            context: None,
        };
        let bytes = project.serialize().unwrap();
        assert!(validate_for_agent(&bytes).is_err());
    }

    #[test]
    fn settings_deserialize_old_json_missing_new_fields() {
        let old_json = r#"{
            "mode": "LocalDocker",
            "compose_file": "C:\\demo\\compose.yaml",
            "console_url": "https://localhost:8443",
            "ca_cert_path": "",
            "provision_dir": "",
            "tenant": "demo",
            "environment": "qa",
            "pool": "default",
            "binding": "v1",
            "os": "linux",
            "ttl_days": 14,
            "enqueue_now": true,
            "pair_local_keys": false
        }"#;
        let settings: PublishSettings = serde_json::from_str(old_json).unwrap();
        assert_eq!(settings.mode, PublishMode::LocalDocker);
        assert_eq!(settings.os, "linux");
        assert_eq!(settings.ttl_days, 14);
        assert!(settings.enqueue_now);
        assert!(!settings.pair_local_keys);
        assert!(!settings.sync_local_db_bindings);
    }

    #[test]
    fn db_v1_bundle_manifest_omits_secrets_and_warns_dpapi() {
        let dir =
            std::env::temp_dir().join(format!("pipecraft-pub-db-test-{}", random_hex(6).unwrap()));
        let ws = Workspace::open(&dir).unwrap();
        let project = Project {
            version: 2,
            name: "CustomerSync".into(),
            steps: vec![
                pipecraft_core::project::Step {
                    id: "dbInput".into(),
                    values: vec![
                        "src_pg".into(),
                        "SELECT * FROM customers".into(),
                        "0".into(),
                    ],
                    key: "a".into(),
                    x: 0.0,
                    y: 0.0,
                    label: None,
                },
                pipecraft_core::project::Step {
                    id: "dbOutput".into(),
                    values: vec![
                        "dst_pg".into(),
                        "customers_out".into(),
                        "Append rows".into(),
                        "1000".into(),
                        "Show error".into(),
                    ],
                    key: "b".into(),
                    x: 100.0,
                    y: 0.0,
                    label: None,
                },
            ],
            links: vec![pipecraft_core::graph::Link {
                from: "a".into(),
                to: "b".into(),
                port: 0,
                reject: false,
                name: Some("row1".into()),
            }],
            context: None,
        };
        let bytes = project.serialize().unwrap();
        let scope = Scope {
            tenant: "demo".into(),
            environment: "qa".into(),
            pool: "default".into(),
            binding: "v1".into(),
        };
        let bundle = build_signed_bundle(&ws, &bytes, &scope, 3600, false).unwrap();
        let rel: Signed<Manifest> = serde_json::from_slice(&bundle.release_json).unwrap();
        let app: Signed<Approval> = serde_json::from_slice(&bundle.approval_json).unwrap();
        verify_signed("release", &rel, &bundle.release_pub);
        verify_signed("deployment", &app, &bundle.approval_pub);
        assert_eq!(rel.record.runtime, RUNTIME_DB);
        assert_eq!(rel.record.db_bindings, vec!["dst_pg", "src_pg"]);

        for (label, raw) in [
            ("project.flow.json", bundle.project_bytes.as_slice()),
            ("release.json", bundle.release_json.as_slice()),
            ("approval.json", bundle.approval_json.as_slice()),
        ] {
            let text = String::from_utf8_lossy(raw).to_ascii_lowercase();
            for forbidden in [
                "protectedpassword",
                "plain_password",
                "password_env",
                "passwordenv",
                "dpapi",
                "password",
            ] {
                assert!(
                    !text.contains(forbidden),
                    "{label} unexpectedly contained '{forbidden}'"
                );
            }
        }

        assert!(check_dpapi_warning("src_pg", br#"{"protectedPassword":"AQAA"}"#).is_some());
        assert!(check_dpapi_warning(
            "src_pg",
            br#"{"protectedPassword":"AQAA","password_env":"PGPASS"}"#
        )
        .is_none());
        assert!(check_dpapi_warning(
            "src_pg",
            br#"{"protectedPassword":"AQAA","passwordEnv":"PGPASS"}"#
        )
        .is_none());
        assert!(check_dpapi_warning("src_pg", br#"{"password_env":"PGPASS"}"#).is_none());

        drop(ws);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn accepts_db_flow_as_portable_db_v1_artifact() {
        let project = Project {
            version: 2,
            name: "CustomerSync".into(),
            steps: vec![
                pipecraft_core::project::Step {
                    id: "dbInput".into(),
                    values: vec![
                        "test".into(),
                        "SELECT * FROM customer_receive".into(),
                        "0".into(),
                    ],
                    key: "a".into(),
                    x: 0.0,
                    y: 0.0,
                    label: None,
                },
                pipecraft_core::project::Step {
                    id: "map".into(),
                    values: vec!["*".into()],
                    key: "b".into(),
                    x: 100.0,
                    y: 0.0,
                    label: None,
                },
                pipecraft_core::project::Step {
                    id: "dbOutput".into(),
                    values: vec![
                        "test1".into(),
                        "customer_receive".into(),
                        "Append rows".into(),
                        "10000".into(),
                        "Show error".into(),
                    ],
                    key: "c".into(),
                    x: 200.0,
                    y: 0.0,
                    label: None,
                },
            ],
            links: vec![
                pipecraft_core::graph::Link {
                    from: "a".into(),
                    to: "b".into(),
                    port: 0,
                    reject: false,
                    name: Some("row1".into()),
                },
                pipecraft_core::graph::Link {
                    from: "b".into(),
                    to: "c".into(),
                    port: 0,
                    reject: false,
                    name: Some("row2".into()),
                },
            ],
            context: None,
        };
        let bytes = project.serialize().unwrap();
        let plan = validate_for_agent(&bytes).unwrap();
        assert_eq!(plan.runtime, RUNTIME_DB);
        assert_eq!(plan.db_bindings, vec!["test", "test1"]);
        assert_eq!(plan.output, "db:test1/customer_receive");
    }

    fn fake_container(
        id: &str,
        running: bool,
        project: &str,
        service: &str,
        config_files: &str,
        cmd: &[&str],
        ports: Value,
    ) -> Value {
        json!({
            "Id": id,
            "State": { "Running": running },
            "Config": {
                "Cmd": cmd,
                "Labels": {
                    "com.docker.compose.project": project,
                    "com.docker.compose.service": service,
                    "com.docker.compose.project.config_files": config_files,
                }
            },
            "NetworkSettings": {
                "Ports": ports
            }
        })
    }

    #[test]
    fn select_console_container_matches_port_across_stacks() {
        let dev_id = "da2b68a3b3d3535bbcc3f189c0d3668867ccff713f535669f46999b7bbbbd201";
        let prod_id = "22e483dc238bf05927c7411ca25a05b1dc2bfe080cef6178390c1eb38c09dad5";
        let ent_id = "1111111111112222222222223333333333334444444444445555555555556666";
        let inspect = json!([
            fake_container(
                prod_id,
                true,
                "pipecraft-production",
                "console",
                r"C:\repo\compose.production.yaml,C:\repo\production\compose.pg-ha.yaml",
                &["python", "-B", "control_center.py", "serve"],
                json!({ "8443/tcp": [{ "HostIp": "127.0.0.1", "HostPort": "8643" }] }),
            ),
            fake_container(
                dev_id,
                true,
                "pipecraft",
                "console",
                r"C:\repo\compose.yaml",
                &["python", "-B", "control_center.py", "serve"],
                json!({ "8443/tcp": [{ "HostIp": "127.0.0.1", "HostPort": "8443" }] }),
            ),
            fake_container(
                ent_id,
                true,
                "pipecraft-enterprise",
                "console",
                r"C:\repo\compose.enterprise.yaml",
                &["python", "-B", "/app/control_center.py", "serve"],
                json!({ "8443/tcp": [{ "HostIp": "127.0.0.1", "HostPort": "8543" }] }),
            ),
        ])
        .to_string();

        // Even if preferred_compose points to dev compose.yaml, port 8643 selects production.
        assert_eq!(
            select_console_container_id(&inspect, 8643, Some(Path::new(r"C:\repo\compose.yaml"))),
            Some(prod_id.into())
        );
        // Even if preferred_compose points to production compose.yaml, port 8443 selects dev.
        assert_eq!(
            select_console_container_id(
                &inspect,
                8443,
                Some(Path::new(r"C:\repo\compose.production.yaml"))
            ),
            Some(dev_id.into())
        );
        assert_eq!(
            select_console_container_id(&inspect, 8543, None),
            Some(ent_id.into())
        );
        assert_eq!(select_console_container_id(&inspect, 9999, None), None);
    }

    #[test]
    fn select_console_container_prefers_matching_compose_and_rejects_invalid_candidates() {
        let valid_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let preferred_id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let inspect = json!([
            // Stopped
            fake_container(
                "1234567890ab",
                false,
                "pipecraft",
                "console",
                r"C:\repo\compose.yaml",
                &["python", "control_center.py"],
                json!({ "8443/tcp": [{ "HostIp": "127.0.0.1", "HostPort": "8443" }] }),
            ),
            // Wrong cmd
            fake_container(
                "abcdef123456",
                true,
                "pipecraft",
                "console",
                r"C:\repo\compose.yaml",
                &["python", "other.py"],
                json!({ "8443/tcp": [{ "HostIp": "127.0.0.1", "HostPort": "8443" }] }),
            ),
            // Unrelated project without matching preferred compose
            fake_container(
                "fedcba654321",
                true,
                "other-project",
                "console",
                r"C:\other\compose.yaml",
                &["python", "control_center.py"],
                json!({ "8443/tcp": [{ "HostIp": "127.0.0.1", "HostPort": "8443" }] }),
            ),
            // Invalid ID
            fake_container(
                "not-hex-id!!",
                true,
                "pipecraft",
                "console",
                r"C:\repo\compose.yaml",
                &["python", "control_center.py"],
                json!({ "8443/tcp": [{ "HostIp": "127.0.0.1", "HostPort": "8443" }] }),
            ),
            // Non-loopback host IP binding
            fake_container(
                "000011112222",
                true,
                "pipecraft",
                "console",
                r"C:\repo\compose.yaml",
                &["python", "control_center.py"],
                json!({ "8443/tcp": [{ "HostIp": "192.168.1.10", "HostPort": "8443" }] }),
            ),
            // Null port mapping
            fake_container(
                "333344445555",
                true,
                "pipecraft",
                "console",
                r"C:\repo\compose.yaml",
                &["python", "control_center.py"],
                json!({ "8443/tcp": null }),
            ),
            // Valid generic match
            fake_container(
                valid_id,
                true,
                "pipecraft",
                "console",
                r"C:\repo-a\compose.yaml",
                &["python", "control_center.py"],
                json!({ "8443/tcp": [{ "HostIp": "127.0.0.1", "HostPort": "8443" }] }),
            ),
            // Custom project matching preferred compose file
            fake_container(
                preferred_id,
                true,
                "custom-pipecraft",
                "console",
                r"C:\repo-b\compose.yaml,C:\repo-b\override.yaml",
                &["python", "control_center.py"],
                json!({ "8443/tcp": [{ "HostIp": "127.0.0.1", "HostPort": "8443" }] }),
            ),
        ])
        .to_string();

        assert_eq!(
            select_console_container_id(&inspect, 8443, None),
            Some(valid_id.into())
        );
        assert_eq!(
            select_console_container_id(&inspect, 8443, Some(Path::new(r"C:/repo-b/compose.yaml"))),
            Some(preferred_id.into())
        );
        assert_eq!(
            select_console_container_id(&inspect, 8443, Some(Path::new(r"C:\other\compose.yaml"))),
            Some("fedcba654321".into())
        );
    }

    #[test]
    fn extract_dev_compose_file_reads_first_config_entry_for_running_dev_control() {
        let inspect = json!([
            fake_container(
                "111122223333",
                true,
                "pipecraft-production",
                "control",
                r"C:\repo\compose.production.yaml",
                &["haproxy"],
                json!({}),
            ),
            fake_container(
                "444455556666",
                false,
                "pipecraft",
                "control",
                r"C:\stopped\compose.yaml",
                &["python", "control.py"],
                json!({}),
            ),
            fake_container(
                "777788889999",
                true,
                "pipecraft",
                "console",
                r"C:\console\compose.yaml",
                &["python", "control_center.py"],
                json!({}),
            ),
            fake_container(
                "aaaabbbbcccc",
                true,
                "pipecraft",
                "control",
                r" C:\dev\compose.yaml , C:\dev\override.yaml ",
                &["python", "control.py"],
                json!({}),
            ),
        ])
        .to_string();

        assert_eq!(
            extract_dev_compose_file(&inspect),
            Some(PathBuf::from(r"C:\dev\compose.yaml"))
        );
        assert_eq!(extract_dev_compose_file("[]"), None);
    }

    #[test]
    fn load_local_compose_ca_rejects_non_loopback_urls() {
        let dir =
            std::env::temp_dir().join(format!("pipecraft-ca-nonloop-{}", random_hex(6).unwrap()));
        let ws = Workspace::open(&dir).unwrap();
        assert!(load_local_compose_ca(&ws, "https://example.org:8443", "").is_none());
        assert!(load_local_compose_ca(&ws, "https://localhost.example.org:8443", "").is_none());
        drop(ws);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "requires local running Docker pipecraft (:8443) and pipecraft-production (:8643) consoles"]
    fn live_docker_loads_port_matched_console_cas() {
        let dir =
            std::env::temp_dir().join(format!("pipecraft-live-ca-{}", random_hex(6).unwrap()));
        let ws = Workspace::open(&dir).unwrap();
        assert!(
            detect_compose_file(&ws).is_none(),
            "temp workspace should simulate installed Studio with no nearby compose.yaml"
        );

        let ca_dev = load_local_compose_ca(&ws, "https://localhost:8443", "")
            .expect("expected CA cert for https://localhost:8443");
        let ca_prod = load_local_compose_ca(&ws, "https://localhost:8643", "")
            .expect("expected CA cert for https://localhost:8643");
        assert_ne!(
            ca_dev, ca_prod,
            "dev (:8443) and production (:8643) stacks must return distinct CA certs"
        );

        for url in ["https://localhost:8443", "https://localhost:8643"] {
            let (client, base_url) = crate::cloud_sync::build_client(&ws, url, "", "")
                .expect("build_client should succeed using auto-detected Docker CA");
            let resp = client
                .get(format!("{base_url}/api/auth/session"))
                .send()
                .expect("HTTPS /api/auth/session should succeed");
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            let body = resp.text().unwrap_or_default();
            println!("{url} -> HTTP 200: {body}");
        }

        drop(ws);
        let _ = fs::remove_dir_all(&dir);
    }
}
