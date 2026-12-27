//! Control Center account authentication and configuration sync for PipeCraft Studio.
//!
//! Stores non-secret account preferences in `Workspace\.publish\account.json`.
//! Remembered session tokens are encrypted using Windows DPAPI (`crypt32.dll`)
//! and are never written in plaintext to disk on any platform.

use crate::publish::{
    detect_compose_file, format_error_chain, load_local_compose_ca, load_settings, publish_dir,
    save_settings,
};
use ahash::AHashSet;
use pipecraft_app::design::private_setting;
use pipecraft_core::{
    context,
    database::{protect_local_secret, unprotect_local_secret, DbProfile, PROVIDERS},
    git,
    workspace::{atomic_write, check_name, read_limited, require_local, Workspace},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::Path,
    process::Command,
    time::Duration,
};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountSettings {
    #[serde(default = "default_console_url")]
    pub console_url: String,
    #[serde(default)]
    pub ca_cert_path: String,
    #[serde(default)]
    pub compose_file: String,
    #[serde(default)]
    pub last_username: String,
    #[serde(default)]
    pub remember_session: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protected_token: String,
    #[serde(default)]
    pub last_sync_at: Option<u64>,
    #[serde(default)]
    pub last_shared_version: u64,
    #[serde(default)]
    pub last_personal_version: u64,
}

fn default_console_url() -> String {
    "https://localhost:8443".into()
}

impl Default for AccountSettings {
    fn default() -> Self {
        Self {
            console_url: default_console_url(),
            ca_cert_path: String::new(),
            compose_file: String::new(),
            last_username: String::new(),
            remember_session: false,
            protected_token: String::new(),
            last_sync_at: None,
            last_shared_version: 0,
            last_personal_version: 0,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UserProfile {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub role_id: String,
    #[serde(default)]
    pub role_name: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub tenant: String,
    #[serde(default)]
    pub environment: String,
    #[serde(default)]
    pub pool: String,
    #[serde(default)]
    pub binding: String,
}

impl UserProfile {
    pub fn has_perm(&self, perm: &str) -> bool {
        self.permissions.iter().any(|p| p == perm)
    }

    pub fn label(&self) -> &str {
        if !self.display_name.trim().is_empty() {
            &self.display_name
        } else {
            &self.username
        }
    }
}

#[derive(Clone, Debug)]
pub struct CloudSession {
    pub console_url: String,
    pub ca_cert_path: String,
    pub compose_file: String,
    pub access_token: String,
    pub expires_at: Option<u64>,
    pub user: UserProfile,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionVerifyError {
    Unauthorized(String),
    Unavailable(String),
}

impl SessionVerifyError {
    #[allow(dead_code)]
    pub fn message(&self) -> &str {
        match self {
            Self::Unauthorized(m) | Self::Unavailable(m) => m,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PublishDefaultsConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_days: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enqueue_now: Option<bool>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SyncedDbProfile {
    pub name: String,
    pub provider: String,
    #[serde(default)]
    pub driver: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: String,
    #[serde(default)]
    pub database: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password_env: String,
    #[serde(default)]
    pub integrated_auth: bool,
    #[serde(default = "default_true")]
    pub use_tls: bool,
    #[serde(default)]
    pub extra: String,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StudioPreferencesConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dark_mode: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub favorites: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_references: Option<Vec<String>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StudioSyncConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_defaults: Option<PublishDefaultsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contexts: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connections: Option<Vec<SyncedDbProfile>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferences: Option<StudioPreferencesConfig>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ConfigLayer {
    #[serde(default)]
    pub version: u64,
    #[serde(default)]
    pub updated_by: String,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default)]
    pub config: StudioSyncConfig,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RemoteConfigSnapshot {
    #[serde(default)]
    private_registry: Option<bool>,
    // Set only after validating the actual request origin and response.
    #[serde(skip)]
    pub allows_local_data: bool,
    #[serde(default)]
    pub server_time: u64,
    #[serde(default)]
    pub user: UserProfile,
    #[serde(default)]
    pub shared: ConfigLayer,
    #[serde(default)]
    pub personal: ConfigLayer,
    #[serde(default)]
    pub effective: StudioSyncConfig,
    #[serde(default)]
    pub can_write_shared: bool,
    #[serde(default)]
    pub can_write_personal: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct SyncSelection {
    pub publish_defaults: bool,
    pub contexts: bool,
    pub connections: bool,
    pub preferences: bool,
}

impl Default for SyncSelection {
    fn default() -> Self {
        Self {
            publish_defaults: true,
            contexts: false,
            connections: false,
            preferences: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigScope {
    Personal,
    Shared,
}

impl ConfigScope {
    pub fn as_str(self) -> &'static str {
        match self {
            ConfigScope::Personal => "personal",
            ConfigScope::Shared => "shared",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ApplyReport {
    pub publish_updated: bool,
    pub contexts_synced: Vec<String>,
    pub connections_synced: Vec<String>,
    pub connections_preserved_passwords: Vec<String>,
    pub dark_mode: Option<bool>,
    pub favorites_count: usize,
    pub references_count: usize,
}

#[derive(Deserialize)]
struct LoginResponse {
    #[serde(default)]
    authenticated: bool,
    #[serde(default)]
    access_token: String,
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default)]
    user: UserProfile,
}

#[derive(Deserialize)]
struct MeResponse {
    #[serde(default)]
    authenticated: bool,
    #[serde(default)]
    user: UserProfile,
}

pub fn account_path(workspace: &Workspace) -> std::path::PathBuf {
    publish_dir(workspace).join("account.json")
}

pub fn load_account_settings(workspace: &Workspace) -> AccountSettings {
    let mut settings = read_limited(&account_path(workspace), 64 * 1024)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<AccountSettings>(&bytes).ok())
        .unwrap_or_default();
    if settings.console_url.trim().is_empty() {
        settings.console_url = default_console_url();
    }
    if settings.compose_file.trim().is_empty() {
        if let Some(found) = detect_compose_file(workspace) {
            settings.compose_file = found.display().to_string();
        }
    }
    settings
}

pub fn save_account_settings(
    workspace: &Workspace,
    settings: &AccountSettings,
) -> Result<(), String> {
    let dir = publish_dir(workspace);
    if git::is_repository(&workspace.root) {
        git::ensure_gitignore(&workspace.root).map_err(|e| e.to_string())?;
    }
    require_local(&dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&dir).map_err(|e| format!("Could not create .publish folder: {e}"))?;
    let bytes = serde_json::to_vec_pretty(settings).map_err(|e| e.to_string())?;
    atomic_write(&account_path(workspace), true, |f| {
        f.write_all(&bytes)?;
        f.sync_all()?;
        Ok(())
    })
    .map_err(|e| format!("Could not save account settings: {e}"))?;
    Ok(())
}

fn session_entropy(settings: &AccountSettings) -> Option<Vec<u8>> {
    // A remembered login is valid only for the console and trust source
    // selected during sign-in. Old unbound tokens require a fresh login.
    let url = validate_console_url(&settings.console_url).ok()?;
    let ca = settings.ca_cert_path.trim();
    let compose = if ca.is_empty() && crate::publish::dev_console(url.as_str()).is_ok() {
        settings.compose_file.trim()
    } else {
        ""
    };
    serde_json::to_vec(&("PipeCraft.StudioAccount.v2", url.as_str(), ca, compose)).ok()
}

pub fn save_session_token(settings: &mut AccountSettings, token: &str) {
    if settings.remember_session && !token.is_empty() {
        settings.protected_token = session_entropy(settings)
            .and_then(|entropy| protect_local_secret(token, &entropy)).unwrap_or_default();
    } else {
        settings.protected_token.clear();
    }
}

pub fn load_session_token(settings: &AccountSettings) -> Option<String> {
    if !settings.remember_session || settings.protected_token.trim().is_empty() {
        return None;
    }
    unprotect_local_secret(&settings.protected_token, &session_entropy(settings)?)
}

pub fn validate_console_url(raw: &str) -> Result<reqwest::Url, String> {
    const ERR: &str = "Enter a valid HTTPS Control Center URL (or loopback HTTP such as http://127.0.0.1:8090).";
    let trimmed = raw.trim();
    if trimmed.contains(['@', '\\']) || trimmed.chars().any(char::is_control) {
        return Err(ERR.into());
    }
    let url = reqwest::Url::parse(trimmed).map_err(|_| ERR.to_string())?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ERR.into());
    }
    let host = url.host_str().ok_or_else(|| ERR.to_string())?;
    let is_loopback = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    match url.scheme() {
        "https" => Ok(url),
        "http" if is_loopback => Ok(url),
        _ => Err("Use HTTPS for non-loopback Control Center servers.".into()),
    }
}

pub fn build_client(
    workspace: &Workspace,
    console_url: &str,
    ca_cert_path: &str,
    compose_file: &str,
) -> Result<(reqwest::blocking::Client, String), String> {
    let url = validate_console_url(console_url)?;
    let base_url = url.as_str().trim_end_matches('/').to_string();
    let is_loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    let mut builder = reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve("localhost", std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
        .timeout(Duration::from_secs(20))
        .https_only(base_url.starts_with("https://"));

    let ca_trimmed = ca_cert_path.trim();
    if !ca_trimmed.is_empty() {
        let pem = read_limited(Path::new(ca_trimmed), 128 * 1024)
            .map_err(|e| format!("Could not read CA certificate: {e}"))?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .map_err(|e| format!("Invalid CA certificate PEM: {e}"))?;
        builder = builder.tls_built_in_root_certs(false);
        builder = builder.add_root_certificate(cert);
    } else if base_url.starts_with("https://") && is_loopback {
        if let Some(pem) = load_local_compose_ca(workspace, &base_url, compose_file) {
            let cert = reqwest::Certificate::from_pem(&pem)
                .map_err(|e| format!("Invalid local Docker CA certificate: {e}"))?;
            builder = builder.tls_built_in_root_certs(false);
            builder = builder.add_root_certificate(cert);
        } else {
            return Err(
                "No CA certificate provided and could not read /control/ca.pem from local Docker Compose. Specify a CA cert PEM path under TLS & Docker Compose."
                    .into(),
            );
        }
    }

    let client = builder
        .build()
        .map_err(|e| format!("Could not initialize HTTPS client: {e}"))?;
    Ok((client, base_url))
}

fn api_error_message(status: reqwest::StatusCode, body: &str) -> String {
    let code = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v.get("error").and_then(Value::as_str).map(String::from));
    match code.as_deref() {
        Some("invalid_credentials") => "Invalid username, password, or token.".into(),
        Some("unauthorized") => "Session expired or unauthorized. Please sign in again.".into(),
        Some("forbidden") => "Your role does not have permission for this action.".into(),
        Some("login_rate_limited") => {
            "Too many sign-in attempts. Please wait a moment and try again.".into()
        }
        Some("dispatch_held") => "Job dispatch is currently held by an administrator.".into(),
        Some("audit_policy_managed_externally") => {
            "Audit policy is managed externally and cannot be changed here.".into()
        }
        Some("postgres_unavailable") => {
            "Control Center database is temporarily unavailable. Please try again shortly.".into()
        }
        Some("invalid_password") => {
            "Password does not meet the Control Center password policy.".into()
        }
        Some("config_version_conflict") => {
            "Remote configuration changed since last refresh. Click Refresh and retry.".into()
        }
        Some("secrets_not_allowed") => {
            "Database passwords are never allowed in synced config. Use password_env or keep passwords local.".into()
        }
        Some("invalid_config") => "Configuration payload was rejected by Control Center.".into(),
        Some(other) => format!("Control Center error ({status}): {other}"),
        None => format!("Control Center request failed (HTTP {status})."),
    }
}

pub const NAMED_ACCOUNTS_ONLY_MESSAGE: &str =
    "This production console requires an individual username and password. Shared operator tokens are disabled.";

#[derive(Deserialize)]
struct SessionProbeResponse {
    #[serde(default)]
    named_accounts_only: bool,
}

/// Probe `/api/auth/session` to detect whether the console enforces named individual accounts.
pub fn probe_named_accounts_only(
    workspace: &Workspace,
    console_url: &str,
    ca_cert_path: &str,
    compose_file: &str,
) -> bool {
    let Ok((client, base_url)) =
        build_client(workspace, console_url, ca_cert_path, compose_file)
    else {
        return false;
    };
    let Ok(resp) = client.get(format!("{base_url}/api/auth/session")).send() else {
        return false;
    };
    if !resp.status().is_success() {
        return false;
    }
    resp.text()
        .ok()
        .and_then(|t| serde_json::from_str::<SessionProbeResponse>(&t).ok())
        .is_some_and(|p| p.named_accounts_only)
}

pub fn login_with_password(
    workspace: &Workspace,
    console_url: &str,
    ca_cert_path: &str,
    compose_file: &str,
    username: &str,
    password: &str,
) -> Result<CloudSession, String> {
    let uname = username.trim();
    if uname.is_empty() || password.is_empty() {
        return Err("Enter both username and password.".into());
    }
    let (client, base_url) = build_client(workspace, console_url, ca_cert_path, compose_file)?;
    let resp = client
        .post(format!("{base_url}/api/auth/login"))
        .json(&json!({
            "username": uname,
            "password": password,
            "client": "studio",
        }))
        .send()
        .map_err(|e| format!("Could not reach Control Center: {}", format_error_chain(&e)))?;
    let status = resp.status();
    let text = resp.text().unwrap_or_default();
    if !status.is_success() {
        return Err(api_error_message(status, &text));
    }
    let parsed: LoginResponse =
        serde_json::from_str(&text).map_err(|e| format!("Invalid login response: {e}"))?;
    if !parsed.authenticated || parsed.access_token.is_empty() {
        return Err("Control Center did not issue a Studio access token.".into());
    }
    Ok(CloudSession {
        console_url: base_url,
        ca_cert_path: ca_cert_path.trim().to_string(),
        compose_file: compose_file.trim().to_string(),
        access_token: parsed.access_token,
        expires_at: parsed.expires_at,
        user: parsed.user,
    })
}

pub fn login_with_token(
    workspace: &Workspace,
    console_url: &str,
    ca_cert_path: &str,
    compose_file: &str,
    token: &str,
) -> Result<CloudSession, String> {
    let tok = token.trim();
    if !(16..=256).contains(&tok.len()) || !tok.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err("Enter a valid operator token (16-256 visible ASCII characters).".into());
    }
    let (client, base_url) = build_client(workspace, console_url, ca_cert_path, compose_file)?;
    let resp = client
        .post(format!("{base_url}/api/auth/login"))
        .json(&json!({
            "token": tok,
            "client": "studio",
        }))
        .send()
        .map_err(|e| format!("Could not reach Control Center: {}", format_error_chain(&e)))?;
    let status = resp.status();
    let text = resp.text().unwrap_or_default();
    if !status.is_success() {
        return Err(api_error_message(status, &text));
    }
    let parsed: LoginResponse =
        serde_json::from_str(&text).map_err(|e| format!("Invalid login response: {e}"))?;
    if !parsed.authenticated {
        return Err("Operator token was rejected.".into());
    }
    let access_token = if parsed.access_token.is_empty() {
        tok.to_string()
    } else {
        parsed.access_token
    };
    Ok(CloudSession {
        console_url: base_url,
        ca_cert_path: ca_cert_path.trim().to_string(),
        compose_file: compose_file.trim().to_string(),
        access_token,
        expires_at: parsed.expires_at,
        user: parsed.user,
    })
}

pub fn verify_session_detailed(
    workspace: &Workspace,
    console_url: &str,
    ca_cert_path: &str,
    compose_file: &str,
    token: &str,
) -> Result<CloudSession, SessionVerifyError> {
    let (client, base_url) = build_client(workspace, console_url, ca_cert_path, compose_file)
        .map_err(SessionVerifyError::Unavailable)?;
    let resp = client
        .get(format!("{base_url}/api/auth/me"))
        .bearer_auth(token)
        .send()
        .map_err(|e| {
            SessionVerifyError::Unavailable(format!(
                "Could not verify session: {}",
                format_error_chain(&e)
            ))
        })?;
    let status = resp.status();
    let text = resp.text().unwrap_or_default();
    if !status.is_success() {
        let msg = api_error_message(status, &text);
        return if matches!(
            status,
            reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
        ) {
            Err(SessionVerifyError::Unauthorized(msg))
        } else {
            Err(SessionVerifyError::Unavailable(msg))
        };
    }
    let parsed: MeResponse = serde_json::from_str(&text)
        .map_err(|e| SessionVerifyError::Unavailable(format!("Invalid session response: {e}")))?;
    if !parsed.authenticated {
        return Err(SessionVerifyError::Unauthorized(
            "Session is no longer active.".into(),
        ));
    }
    Ok(CloudSession {
        console_url: base_url,
        ca_cert_path: ca_cert_path.trim().to_string(),
        compose_file: compose_file.trim().to_string(),
        access_token: token.to_string(),
        expires_at: None,
        user: parsed.user,
    })
}

#[allow(dead_code)]
pub fn verify_session(
    workspace: &Workspace,
    console_url: &str,
    ca_cert_path: &str,
    compose_file: &str,
    token: &str,
) -> Result<CloudSession, String> {
    verify_session_detailed(workspace, console_url, ca_cert_path, compose_file, token)
        .map_err(|e| e.message().to_string())
}

pub fn logout(workspace: &Workspace, session: &CloudSession) {
    if let Ok((client, base_url)) = build_client(
        workspace,
        &session.console_url,
        &session.ca_cert_path,
        &session.compose_file,
    ) {
        let _ = client
            .post(format!("{base_url}/api/auth/logout"))
            .bearer_auth(&session.access_token)
            .json(&json!({}))
            .send();
    }
}

fn checked_snapshot(base_url: &str, text: &str) -> Result<RemoteConfigSnapshot, String> {
    let mut snap = serde_json::from_str::<RemoteConfigSnapshot>(text)
        .map_err(|e| format!("Invalid config response. {e}"))?;
    snap.allows_local_data = crate::publish::dev_console(base_url).is_ok()
        && snap.private_registry == Some(false);
    if !snap.allows_local_data {
        for cfg in [&mut snap.shared.config, &mut snap.personal.config, &mut snap.effective] {
            cfg.contexts = None;
            cfg.connections = None;
        }
    }
    Ok(snap)
}

pub fn fetch_remote_config(
    workspace: &Workspace,
    session: &CloudSession,
) -> Result<RemoteConfigSnapshot, String> {
    let (client, base_url) = build_client(
        workspace,
        &session.console_url,
        &session.ca_cert_path,
        &session.compose_file,
    )?;
    read_remote_config(&client, &base_url, &session.access_token)
}

fn read_remote_config(
    client: &reqwest::blocking::Client,
    base_url: &str,
    token: &str,
) -> Result<RemoteConfigSnapshot, String> {
    let resp = client
        .get(format!("{base_url}/api/studio/config"))
        .bearer_auth(token)
        .send()
        .map_err(|e| format!("Could not fetch config: {}", format_error_chain(&e)))?;
    let status = resp.status();
    let text = resp.text().unwrap_or_default();
    if !status.is_success() {
        return Err(api_error_message(status, &text));
    }
    checked_snapshot(base_url, &text)
}

pub fn push_remote_config(
    workspace: &Workspace,
    session: &CloudSession,
    scope: ConfigScope,
    base_version: Option<u64>,
    config: &StudioSyncConfig,
) -> Result<RemoteConfigSnapshot, String> {
    let (client, base_url) = build_client(
        workspace,
        &session.console_url,
        &session.ca_cert_path,
        &session.compose_file,
    )?;
    if config.contexts.is_some() || config.connections.is_some() {
        // Recheck the current console, even if a previous refresh allowed
        // development-only data. A local port could now serve a different stack.
        if crate::publish::dev_console(&base_url).is_err()
            || !read_remote_config(&client, &base_url, &session.access_token)?.allows_local_data
        {
            return Err("Contexts and DB profiles require a verified local SQLite console.".into());
        }
    }
    let mut body = json!({
        "scope": scope.as_str(),
        "config": config,
    });
    if let Some(v) = base_version {
        body["base_version"] = Value::Number(v.into());
    }
    let resp = client
        .post(format!("{base_url}/api/studio/config"))
        .bearer_auth(&session.access_token)
        .json(&body)
        .send()
        .map_err(|e| format!("Could not push config: {}", format_error_chain(&e)))?;
    let status = resp.status();
    let text = resp.text().unwrap_or_default();
    if !status.is_success() {
        return Err(api_error_message(status, &text));
    }
    checked_snapshot(&base_url, &text)
}

pub fn collect_local_config(
    workspace: &Workspace,
    dark_mode: bool,
    selection: SyncSelection,
) -> Result<StudioSyncConfig, String> {
    let mut cfg = StudioSyncConfig::default();

    if selection.publish_defaults {
        let s = load_settings(workspace);
        cfg.publish_defaults = Some(PublishDefaultsConfig {
            tenant: Some(s.tenant.trim().to_string()),
            environment: Some(s.environment.trim().to_string()),
            pool: Some(s.pool.trim().to_string()),
            binding: Some(s.binding.trim().to_string()),
            os: Some(s.os),
            ttl_days: Some(s.ttl_days.clamp(1, 365)),
            enqueue_now: Some(s.enqueue_now),
        });
    }

    if selection.contexts {
        let mut map = BTreeMap::new();
        for name in workspace.list_contexts().map_err(|e| e.to_string())? {
            let body = workspace.open_context(&name).map_err(|e| e.to_string())?;
            if body.lines().any(private_setting) {
                return Err("A reusable context contains a path or possible credential. Deselect contexts or remove the sensitive value.".into());
            }
            map.insert(name, body);
        }
        cfg.contexts = Some(map);
    }

    if selection.connections {
        let mut profiles = Vec::new();
        for name in workspace.list_connections().map_err(|e| e.to_string())? {
            let p = workspace.open_connection(&name).map_err(|e| e.to_string())?;
            // Free-form driver parameters can themselves contain credentials.
            if [&p.driver, &p.host, &p.database, &p.username, &p.extra].iter().any(|v| private_setting(v)) {
                return Err("A DB profile contains a path or possible credential. Deselect DB profiles or remove the sensitive value.".into());
            }
            // Never include plain_password or protected_password in synced config.
            profiles.push(SyncedDbProfile {
                name,
                provider: p.provider,
                driver: p.driver,
                host: p.host,
                port: p.port,
                database: p.database,
                username: p.username,
                password_env: p.password_env,
                integrated_auth: p.integrated_auth,
                use_tls: p.use_tls,
                extra: p.extra,
            });
        }
        cfg.connections = Some(profiles);
    }

    if selection.preferences {
        let mut favorites: Vec<String> = workspace.read_saved().into_iter().collect();
        favorites.sort();
        let mut saved_references: Vec<String> = workspace.read_saved_references().into_iter().collect();
        saved_references.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
        cfg.preferences = Some(StudioPreferencesConfig {
            dark_mode: Some(dark_mode),
            favorites: Some(favorites),
            saved_references: Some(saved_references),
        });
    }

    Ok(cfg)
}

pub fn apply_remote_config(
    workspace: &Workspace,
    remote: &RemoteConfigSnapshot,
    selection: SyncSelection,
) -> Result<ApplyReport, String> {
    let mut report = ApplyReport::default();
    let eff = &remote.effective;

    if selection.publish_defaults {
        if let Some(ref pd) = eff.publish_defaults {
            let mut local = load_settings(workspace);
            if let Some(ref v) = pd.tenant {
                local.tenant = v.clone();
            }
            if let Some(ref v) = pd.environment {
                local.environment = v.clone();
            }
            if let Some(ref v) = pd.pool {
                local.pool = v.clone();
            }
            if let Some(ref v) = pd.binding {
                local.binding = v.clone();
            }
            if let Some(ref v) = pd.os {
                if matches!(v.as_str(), "any" | "windows" | "linux") {
                    local.os = v.clone();
                }
            }
            if let Some(v) = pd.ttl_days {
                local.ttl_days = v.clamp(1, 365);
            }
            if let Some(v) = pd.enqueue_now {
                local.enqueue_now = v;
            }
            save_settings(workspace, &local)?;
            report.publish_updated = true;
        }
    }

    if selection.contexts && remote.allows_local_data {
        if let Some(ref ctxs) = eff.contexts {
            for (name, body) in ctxs {
                check_name(name).map_err(|e| format!("Invalid context name '{name}': {e}"))?;
                context::parse_context(Some(body))
                    .map_err(|e| format!("Invalid synced context '{name}': {e}"))?;
                workspace
                    .save_context(name, body, true)
                    .map_err(|e| format!("Could not save context '{name}': {e}"))?;
                report.contexts_synced.push(name.clone());
            }
        }
    }

    if selection.connections && remote.allows_local_data {
        if let Some(ref conns) = eff.connections {
            for synced in conns {
                check_name(&synced.name)
                    .map_err(|e| format!("Invalid DB connection name '{}': {e}", synced.name))?;
                if !PROVIDERS.contains(&synced.provider.as_str()) {
                    return Err(format!(
                        "Unsupported DB provider '{}' in synced profile '{}'.",
                        synced.provider, synced.name
                    ));
                }
                let existing = workspace.open_connection(&synced.name).ok();
                let mut profile = DbProfile {
                    version: 1,
                    name: synced.name.clone(),
                    provider: synced.provider.clone(),
                    driver: synced.driver.clone(),
                    host: synced.host.clone(),
                    port: synced.port.clone(),
                    database: synced.database.clone(),
                    username: synced.username.clone(),
                    protected_password: String::new(),
                    password_env: synced.password_env.clone(),
                    integrated_auth: synced.integrated_auth,
                    use_tls: synced.use_tls,
                    extra: synced.extra.clone(),
                    plain_password: String::new(),
                };
                if let Some(prev) = existing {
                    if !prev.plain_password.is_empty() || !prev.protected_password.is_empty() {
                        // Never rebind a saved local password to a different server,
                        // or silently erase it while applying a metadata-only update.
                        if prev.provider != profile.provider || prev.driver != profile.driver
                            || prev.host != profile.host || prev.port != profile.port
                            || prev.database != profile.database || prev.username != profile.username
                            || prev.use_tls != profile.use_tls || prev.extra != profile.extra
                            || prev.integrated_auth != profile.integrated_auth
                            || prev.password_env != profile.password_env
                        {
                            return Err("A synced profile conflicts with a saved local password. Review the connection locally before syncing.".into());
                        }
                        profile.plain_password = prev.plain_password;
                        profile.protected_password = prev.protected_password;
                        report.connections_preserved_passwords.push(synced.name.clone());
                    }
                }
                workspace
                    .save_connection(&profile, true)
                    .map_err(|e| format!("Could not save DB profile '{}': {e}", synced.name))?;
                report.connections_synced.push(synced.name.clone());
            }
        }
    }

    if selection.preferences {
        if let Some(ref prefs) = eff.preferences {
            if let Some(dark) = prefs.dark_mode {
                report.dark_mode = Some(dark);
            }
            if let Some(ref favs) = prefs.favorites {
                let set: AHashSet<String> = favs.iter().cloned().collect();
                workspace.write_saved(&set).map_err(|e| e.to_string())?;
                report.favorites_count = workspace.read_saved().len();
            }
            if let Some(ref refs) = prefs.saved_references {
                let set: AHashSet<String> = refs.iter().cloned().collect();
                workspace
                    .write_saved_references(&set)
                    .map_err(|e| e.to_string())?;
                report.references_count = set.len();
            }
        }
    }

    Ok(report)
}

pub fn open_console_url(url: &str) {
    if validate_console_url(url).is_err() {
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
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_workspace(tag: &str) -> (std::path::PathBuf, Workspace) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("pipecraft-sync-test-{tag}-{nanos}"));
        let ws = Workspace::open(&dir).unwrap();
        (dir, ws)
    }

    #[cfg(windows)]
    #[test]
    fn remembered_session_is_bound_to_origin_and_trust_source() {
        let mut settings = AccountSettings { remember_session: true, ..Default::default() };
        save_session_token(&mut settings, "session-value");
        assert_eq!(load_session_token(&settings).as_deref(), Some("session-value"));
        settings.ca_cert_path = "another-ca.pem".into();
        assert!(load_session_token(&settings).is_none());
        settings.ca_cert_path.clear();
        settings.console_url = "https://example.org".into();
        assert!(load_session_token(&settings).is_none());
    }

    #[test]
    fn only_explicit_local_sqlite_responses_can_supply_contexts_or_bindings() {
        let body = r#"{"private_registry":false,"effective":{"contexts":{"demo":"k=v"},"connections":[]}}"#;
        let local = checked_snapshot("https://localhost:8443", body).unwrap();
        assert!(local.allows_local_data && local.effective.contexts.is_some());
        let external = checked_snapshot("https://example.org", body).unwrap();
        assert!(!external.allows_local_data);
        assert!(external.effective.contexts.is_none() && external.effective.connections.is_none());
    }

    #[test]
    fn enterprise_or_unknown_console_never_receives_a_private_config_post() {
        use std::{io::{BufReader, BufRead}, net::TcpListener};
        let (dir, ws) = temp_workspace("mode-probe");
        let config = StudioSyncConfig {
            contexts: Some(BTreeMap::from([("demo".into(), "marker=DO_NOT_UPLOAD".into())])),
            ..Default::default()
        };
        for body in [r#"{"private_registry":true}"#, "{}"] {
            let socket = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let session = CloudSession {
                console_url: format!("http://{}", socket.local_addr().unwrap()),
                ca_cert_path: String::new(), compose_file: String::new(),
                access_token: "synthetic-session".into(), expires_at: None,
                user: Default::default()
            };
            let probe = std::thread::spawn(move || {
                let (mut stream, _) = socket.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut reader = BufReader::new(&stream);
                let mut req = String::new();
                while !req.ends_with("\r\n\r\n") {
                    assert_ne!(reader.read_line(&mut req).unwrap(), 0);
                }
                assert!(req.starts_with("GET /api/studio/config "));
                assert!(!req.contains("DO_NOT_UPLOAD"));
                write!(stream, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}", body.len(), body).unwrap();
            });
            let err = push_remote_config(&ws, &session, ConfigScope::Personal, None, &config).unwrap_err();
            probe.join().unwrap();
            assert!(err.contains("verified local SQLite"), "{err}");
        }
        drop(ws);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_console_urls() {
        assert!(validate_console_url("https://control.example.com:8443").is_ok());
        assert!(validate_console_url("https://localhost:8443").is_ok());
        assert!(validate_console_url("http://127.0.0.1:8090").is_ok());
        assert!(validate_console_url("http://localhost:8090").is_ok());
        assert!(validate_console_url("http://control.example.com:8090").is_err());
        assert!(validate_console_url("https://user:pass@localhost:8443").is_err());
        assert!(validate_console_url("https://localhost:8443/api").is_err());
        assert!(validate_console_url("https://localhost:8443?x=1").is_err());
    }

    #[test]
    fn collect_strips_passwords_and_local_paths() {
        let (dir, ws) = temp_workspace("collect");
        let mut settings = load_settings(&ws);
        settings.compose_file = r"C:\private\compose.yaml".into();
        settings.console_url = "https://localhost:8443".into();
        settings.tenant = "acme".into();
        settings.environment = "staging".into();
        settings.pool = "etl".into();
        settings.binding = "v2".into();
        save_settings(&ws, &settings).unwrap();

        let conn = DbProfile {
            name: "warehouse".into(),
            provider: "PostgreSQL".into(),
            host: "db.internal".into(),
            port: "5432".into(),
            database: "analytics".into(),
            username: "etl_user".into(),
            plain_password: "super-secret-password".into(),
            use_tls: true,
            ..Default::default()
        };
        ws.save_connection(&conn, true).unwrap();
        ws.save_context("defaults", "region=apac\n", true).unwrap();

        let default_config = collect_local_config(&ws, true, SyncSelection::default()).unwrap();
        assert!(default_config.contexts.is_none() && default_config.connections.is_none());
        let selection = SyncSelection { contexts: true, connections: true, ..Default::default() };
        let collected = collect_local_config(&ws, true, selection).unwrap();
        let encoded = serde_json::to_string(&collected).unwrap();
        assert!(!encoded.contains("super-secret-password"));
        assert!(!encoded.contains("protectedPassword"));
        assert!(!encoded.contains("compose.yaml"));
        assert!(!encoded.contains("localhost:8443"));
        let pd = collected.publish_defaults.unwrap();
        assert_eq!(pd.tenant.as_deref(), Some("acme"));
        assert_eq!(pd.pool.as_deref(), Some("etl"));
        assert_eq!(collected.contexts.unwrap().get("defaults").map(String::as_str), Some("region=apac\n"));
        assert_eq!(collected.connections.unwrap()[0].host, "db.internal");

        drop(ws);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_preserves_local_paths_and_existing_db_passwords() {
        let (dir, ws) = temp_workspace("apply");
        let mut local_settings = load_settings(&ws);
        local_settings.compose_file = r"C:\local\compose.yaml".into();
        local_settings.provision_dir = r"C:\local\prov".into();
        local_settings.tenant = "old".into();
        save_settings(&ws, &local_settings).unwrap();

        let existing_conn = DbProfile {
            name: "orders_pg".into(),
            provider: "PostgreSQL".into(),
            host: "old-host".into(),
            port: "5432".into(),
            database: "orders".into(),
            username: "writer".into(),
            plain_password: "keep-my-local-password".into(),
            use_tls: true,
            ..Default::default()
        };
        ws.save_connection(&existing_conn, true).unwrap();

        let mut contexts = BTreeMap::new();
        contexts.insert("team".into(), "env=prod\n".into());
        let remote = RemoteConfigSnapshot {
            server_time: 100,
            allows_local_data: true,
            effective: StudioSyncConfig {
                publish_defaults: Some(PublishDefaultsConfig {
                    tenant: Some("acme".into()),
                    environment: Some("prod".into()),
                    pool: Some("batch".into()),
                    binding: Some("v3".into()),
                    os: Some("linux".into()),
                    ttl_days: Some(14),
                    enqueue_now: Some(false),
                }),
                contexts: Some(contexts),
                connections: Some(vec![SyncedDbProfile {
                    name: "orders_pg".into(),
                    provider: "PostgreSQL".into(),
                    host: "old-host".into(),
                    port: "5432".into(),
                    database: "orders".into(),
                    username: "writer".into(),
                    password_env: String::new(),
                    integrated_auth: false,
                    use_tls: true,
                    driver: String::new(),
                    extra: String::new(),
                }]),
                preferences: Some(StudioPreferencesConfig {
                    dark_mode: Some(true),
                    favorites: Some(vec!["map".into()]),
                    saved_references: Some(vec!["tMap".into()]),
                }),
            },
            ..Default::default()
        };

        let selection = SyncSelection { contexts: true, connections: true, ..Default::default() };
        let report = apply_remote_config(&ws, &remote, selection).unwrap();
        assert!(report.publish_updated);
        assert_eq!(report.contexts_synced, vec!["team"]);
        assert_eq!(report.connections_synced, vec!["orders_pg"]);
        assert_eq!(report.dark_mode, Some(true));

        let updated_settings = load_settings(&ws);
        assert_eq!(updated_settings.tenant, "acme");
        assert_eq!(updated_settings.environment, "prod");
        assert_eq!(updated_settings.pool, "batch");
        assert_eq!(updated_settings.binding, "v3");
        assert_eq!(updated_settings.compose_file, r"C:\local\compose.yaml");
        assert_eq!(updated_settings.provision_dir, r"C:\local\prov");

        let reloaded_conn = ws.open_connection("orders_pg").unwrap();
        assert_eq!(reloaded_conn.host, "old-host");
        #[cfg(windows)]
        {
            assert_eq!(report.connections_preserved_passwords, vec!["orders_pg"]);
            assert_eq!(reloaded_conn.plain_password, "keep-my-local-password");
        }
        #[cfg(windows)]
        {
            let mut changed = remote.clone();
            changed.effective.connections.as_mut().unwrap()[0].host = "new-host.internal".into();
            assert!(apply_remote_config(&ws, &changed, selection).is_err());
            let unchanged = ws.open_connection("orders_pg").unwrap();
            assert_eq!(unchanged.host, "old-host");
            assert_eq!(unchanged.plain_password, "keep-my-local-password");
        }
        assert_eq!(ws.open_context("team").unwrap(), "env=prod\n");
        assert!(ws.read_saved().contains("map"));
        assert!(ws.read_saved_references().contains("tMap"));

        drop(ws);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn api_error_messages_cover_production_codes() {
        let cases = [
            ("login_rate_limited", "Too many sign-in attempts"),
            ("dispatch_held", "currently held"),
            ("audit_policy_managed_externally", "managed externally"),
            ("postgres_unavailable", "database is temporarily unavailable"),
            ("invalid_password", "password policy"),
        ];
        for (code, expected) in cases {
            let body = json!({ "error": code }).to_string();
            let msg = api_error_message(reqwest::StatusCode::BAD_REQUEST, &body);
            assert!(
                msg.contains(expected),
                "code {code} produced unexpected message: {msg}"
            );
        }
    }

    #[test]
    fn probe_named_accounts_only_reads_session_flag() {
        use std::{
            io::{BufRead, BufReader},
            net::TcpListener,
        };
        let (dir, ws) = temp_workspace("named-probe");
        for (body, expected) in [
            (r#"{"authenticated":false,"named_accounts_only":true}"#, true),
            (r#"{"authenticated":false,"allow_dev_tokens":true}"#, false),
        ] {
            let socket = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let url = format!("http://{}", socket.local_addr().unwrap());
            let server = std::thread::spawn(move || {
                let (mut stream, _) = socket.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut reader = BufReader::new(&stream);
                let mut req = String::new();
                while !req.ends_with("\r\n\r\n") {
                    assert_ne!(reader.read_line(&mut req).unwrap(), 0);
                }
                assert!(req.starts_with("GET /api/auth/session "));
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .unwrap();
            });
            assert_eq!(probe_named_accounts_only(&ws, &url, "", ""), expected);
            server.join().unwrap();
        }
        drop(ws);
        let _ = fs::remove_dir_all(&dir);
    }
}
