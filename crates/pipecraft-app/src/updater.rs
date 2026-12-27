//! Studio self-update checker, verifier, and Windows installer launcher.
//!
//! Preferences are persisted atomically to `Workspace\.publish\update.json`.
//! Downloads are streamed into `%TEMP%\PipeCraft-Studio-Updates` as `.part` files,
//! verified against SHA-256 (asset digest and/or `SHA256SUMS.txt`), and only then
//! renamed to the final `.exe`.

use crate::cloud_sync::CloudSession;
use crate::publish::publish_dir;
use pipecraft_core::workspace::{atomic_write, read_limited, require_local, Workspace};
use ring::digest::{Context as DigestContext, SHA256};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::Duration;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
#[allow(dead_code)]
pub const DEFAULT_GITHUB_REPO: &str = "hstpark/PipeCraft-Rust";
pub const DEFAULT_RELEASES_API_URL: &str =
    "https://api.github.com/repos/hstpark/PipeCraft-Rust/releases/latest";
pub const DEFAULT_RELEASES_PAGE_URL: &str = "https://github.com/hstpark/PipeCraft-Rust/releases";

const MAX_PREFS_BYTES: usize = 16 * 1024;
const MAX_METADATA_BYTES: u64 = 512 * 1024;
const MAX_CHECKSUMS_BYTES: u64 = 64 * 1024;
const MAX_INSTALLER_BYTES: u64 = 256 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const DOWNLOAD_CHUNK_BYTES: usize = 32 * 1024;
const UPDATE_DIR_NAME: &str = "PipeCraft-Studio-Updates";
const PREFS_FILE_NAME: &str = "update.json";

#[derive(Clone, Debug, PartialEq, Eq)]
enum PreReleaseIdent {
    Numeric(u64),
    AlphaNumeric(String),
}

impl Ord for PreReleaseIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::AlphaNumeric(_)) => Ordering::Less,
            (Self::AlphaNumeric(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNumeric(a), Self::AlphaNumeric(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreReleaseIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pre_release: Vec<PreReleaseIdent>,
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (self.pre_release.is_empty(), other.pre_release.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre_release.cmp(&other.pre_release),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Parse a SemVer 2.0 version string, accepting an optional leading `v`/`V`
/// and ignoring `+build` metadata.
pub fn parse_semver(raw: &str) -> Option<SemVer> {
    let trimmed = raw.trim();
    let without_v = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let without_build = without_v
        .split_once('+')
        .map_or(without_v, |(head, _)| head);
    let (core, pre_raw) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };

    let mut nums = core.split('.');
    let major_s = nums.next()?;
    let minor_s = nums.next()?;
    let patch_s = nums.next()?;
    if nums.next().is_some() {
        return None;
    }
    let parse_num = |s: &str| -> Option<u64> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u64>().ok()
    };
    let major = parse_num(major_s)?;
    let minor = parse_num(minor_s)?;
    let patch = parse_num(patch_s)?;

    let mut pre_release = Vec::new();
    if let Some(pre) = pre_raw {
        if pre.is_empty() {
            return None;
        }
        for ident in pre.split('.') {
            if ident.is_empty()
                || !ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return None;
            }
            if ident.bytes().all(|b| b.is_ascii_digit()) {
                let n = ident.parse::<u64>().ok()?;
                pre_release.push(PreReleaseIdent::Numeric(n));
            } else {
                pre_release.push(PreReleaseIdent::AlphaNumeric(ident.to_string()));
            }
        }
    }

    Some(SemVer {
        major,
        minor,
        patch,
        pre_release,
    })
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdatePrefs {
    #[serde(default = "default_true")]
    pub auto_check: bool,
    #[serde(default)]
    pub skipped_version: String,
    #[serde(default)]
    pub last_checked_at: Option<u64>,
}

impl Default for UpdatePrefs {
    fn default() -> Self {
        Self {
            auto_check: true,
            skipped_version: String::new(),
            last_checked_at: None,
        }
    }
}

fn update_prefs_path(workspace: &Workspace) -> PathBuf {
    publish_dir(workspace).join(PREFS_FILE_NAME)
}

pub fn load_update_prefs(workspace: &Workspace) -> UpdatePrefs {
    read_limited(&update_prefs_path(workspace), MAX_PREFS_BYTES)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<UpdatePrefs>(&bytes).ok())
        .unwrap_or_default()
}

pub fn save_update_prefs(workspace: &Workspace, prefs: &UpdatePrefs) -> Result<(), String> {
    let dir = publish_dir(workspace);
    require_local(&dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&dir).map_err(|e| format!("Could not create .publish folder: {e}"))?;
    let bytes = serde_json::to_vec_pretty(prefs).map_err(|e| e.to_string())?;
    atomic_write(&update_prefs_path(workspace), true, |f| {
        f.write_all(&bytes)?;
        f.sync_all()?;
        Ok(())
    })
    .map_err(|e| format!("Could not save update preferences: {e}"))?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    #[serde(default)]
    pub size: u64,
    pub download_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub version: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub html_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installer_asset: Option<ReleaseAsset>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksums_asset: Option<ReleaseAsset>,
    #[serde(default)]
    pub all_assets: Vec<ReleaseAsset>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadedInstaller {
    pub path: PathBuf,
    pub sha256: String,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub enum UpdateCheckResult {
    UpToDate {
        current_version: String,
        latest_version: String,
        release: ReleaseInfo,
    },
    UpdateAvailable {
        #[allow(dead_code)]
        current_version: String,
        release: ReleaseInfo,
    },
    Disabled,
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

fn is_trusted_github_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    matches!(lower.as_str(), "github.com" | "api.github.com")
        || (lower.len() > ".githubusercontent.com".len()
            && lower.ends_with(".githubusercontent.com"))
}

pub fn validate_update_url(raw: &str) -> Result<reqwest::Url, String> {
    const ERR: &str = "Invalid update URL: use HTTPS (or loopback HTTP for local testing).";
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\\') || trimmed.chars().any(char::is_control) {
        return Err(ERR.into());
    }
    if let Some((_, rest)) = trimmed.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('@') {
            return Err("Update URL must not contain embedded credentials.".into());
        }
    }
    let url = reqwest::Url::parse(trimmed).map_err(|_| ERR.to_string())?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("Update URL must not contain embedded credentials.".into());
    }
    let host = url.host_str().ok_or_else(|| ERR.to_string())?;
    match url.scheme() {
        "https" => Ok(url),
        "http" if is_loopback_host(host) => Ok(url),
        _ => {
            Err("Update URL must use HTTPS (only loopback HTTP is allowed for local testing)."
                .into())
        }
    }
}

fn build_update_client(
    initial_url: &reqwest::Url,
    timeout: Duration,
) -> Result<reqwest::blocking::Client, String> {
    let initial_host = initial_url
        .host_str()
        .ok_or_else(|| "Update URL has no host.".to_string())?
        .to_ascii_lowercase();
    let initial_https = initial_url.scheme() == "https";
    let initial_loopback = is_loopback_host(&initial_host);
    let user_agent = format!("PipeCraft-Studio/{CURRENT_VERSION}");

    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() > MAX_REDIRECTS {
            return attempt.error("Too many redirects while contacting update server.");
        }
        let next = attempt.url();
        if next.scheme() != "https" && next.scheme() != "http" {
            return attempt.error("Blocked redirect to unsupported URL scheme.");
        }
        if !next.username().is_empty() || next.password().is_some() {
            return attempt.error("Blocked redirect containing embedded credentials.");
        }
        if initial_https && next.scheme() != "https" {
            return attempt.error("Blocked insecure HTTPS-to-HTTP redirect.");
        }
        let Some(next_host) = next.host_str().map(|h| h.to_ascii_lowercase()) else {
            return attempt.error("Blocked redirect without a host.");
        };
        if next.scheme() == "http" {
            if !(initial_loopback && next_host == initial_host && is_loopback_host(&next_host)) {
                return attempt.error("Blocked redirect to non-loopback HTTP host.");
            }
            return attempt.follow();
        }
        if next_host == initial_host || is_trusted_github_host(&next_host) {
            attempt.follow()
        } else {
            attempt.error("Blocked redirect to untrusted update host.")
        }
    });

    let mut builder = reqwest::blocking::Client::builder()
        .redirect(policy)
        .timeout(timeout)
        .user_agent(user_agent)
        .https_only(initial_https);
    if initial_loopback {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|e| format!("Could not initialize HTTPS update client: {e}"))
}

fn normalize_sha256(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let hex_part = match trimmed.split_once(':') {
        Some((prefix, rest)) if prefix.eq_ignore_ascii_case("sha256") => rest.trim(),
        Some(_) => return None,
        None => trimmed,
    };
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(hex_part.to_ascii_lowercase())
}

pub fn parse_sha256sums(text: &str, filename: &str) -> Option<String> {
    let target = filename.trim();
    if target.is_empty() {
        return None;
    }
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, |c: char| c.is_ascii_whitespace());
        let Some(hash_raw) = parts.next() else {
            continue;
        };
        let Some(rest) = parts.next() else {
            continue;
        };
        let entry_name = rest.trim_start().trim_start_matches('*').trim();
        let normalized_entry = entry_name.strip_prefix("./").unwrap_or(entry_name);
        if hash_raw.len() == 64 && normalized_entry.eq_ignore_ascii_case(target) {
            if let Some(hex) = normalize_sha256(hash_raw) {
                return Some(hex);
            }
        }
    }
    None
}

fn is_valid_installer_filename(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.len() < 5 || trimmed.len() > 128 {
        return false;
    }
    if trimmed.contains("..") || trimmed.contains('/') || trimmed.contains('\\') {
        return false;
    }
    if !trimmed.to_ascii_lowercase().ends_with(".exe") {
        return false;
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn is_valid_repo_slug(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some((owner, repo)) = trimmed.split_once('/') else {
        return false;
    };
    if repo.contains('/') {
        return false;
    }
    let valid_part = |p: &str| {
        !p.is_empty()
            && p.len() <= 100
            && p != "."
            && p != ".."
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    valid_part(owner) && valid_part(repo)
}

fn non_empty_str(val: Option<&Value>) -> Option<String> {
    val.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

pub fn parse_release_payload(body: &str) -> Result<ReleaseInfo, String> {
    let root: Value =
        serde_json::from_str(body).map_err(|e| format!("Invalid update metadata JSON: {e}"))?;
    let root_obj = root
        .as_object()
        .ok_or_else(|| "Update metadata must be a JSON object.".to_string())?;

    if root_obj.get("draft").and_then(Value::as_bool) == Some(true) {
        return Err("Latest release is a draft and is not offered for update.".into());
    }
    if root_obj.get("prerelease").and_then(Value::as_bool) == Some(true) {
        return Err("Latest release is a prerelease and is not offered for update.".into());
    }

    let obj = match root_obj.get("release") {
        Some(Value::Object(inner)) => inner,
        Some(Value::Null) => return Err("No release information is currently published.".into()),
        _ => root_obj,
    };

    if obj.get("draft").and_then(Value::as_bool) == Some(true) {
        return Err("Latest release is a draft and is not offered for update.".into());
    }
    if obj.get("prerelease").and_then(Value::as_bool) == Some(true) {
        return Err("Latest release is a prerelease and is not offered for update.".into());
    }

    let tag_raw = non_empty_str(obj.get("tag_name"));
    let version_raw = non_empty_str(obj.get("version"));

    let (tag_name, version) = match (tag_raw, version_raw) {
        (Some(tag), Some(ver)) => {
            if parse_semver(&ver).is_none() {
                return Err(format!("Invalid release version '{ver}'."));
            }
            let clean_ver = ver
                .strip_prefix('v')
                .or_else(|| ver.strip_prefix('V'))
                .unwrap_or(&ver)
                .to_string();
            (tag, clean_ver)
        }
        (Some(tag), None) => {
            if parse_semver(&tag).is_none() {
                return Err(format!("Invalid release tag version '{tag}'."));
            }
            let clean_ver = tag
                .strip_prefix('v')
                .or_else(|| tag.strip_prefix('V'))
                .unwrap_or(&tag)
                .to_string();
            (tag, clean_ver)
        }
        (None, Some(ver)) => {
            if parse_semver(&ver).is_none() {
                return Err(format!("Invalid release version '{ver}'."));
            }
            let clean_ver = ver
                .strip_prefix('v')
                .or_else(|| ver.strip_prefix('V'))
                .unwrap_or(&ver)
                .to_string();
            let tag = if ver.starts_with(['v', 'V']) {
                ver
            } else {
                format!("v{clean_ver}")
            };
            (tag, clean_ver)
        }
        (None, None) => {
            return Err("Update metadata is missing 'tag_name' and 'version'.".into());
        }
    };

    let name = non_empty_str(obj.get("name"))
        .unwrap_or_else(|| format!("PipeCraft Studio v{version}"));
    let notes = obj
        .get("body")
        .or_else(|| obj.get("notes"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let html_url = match non_empty_str(obj.get("html_url"))
        .or_else(|| non_empty_str(obj.get("release_url")))
    {
        Some(raw) => validate_update_url(&raw)?.to_string(),
        None => DEFAULT_RELEASES_PAGE_URL.to_string(),
    };
    let published_at = non_empty_str(obj.get("published_at"));

    let mut all_assets = Vec::new();
    if let Some(arr) = obj.get("assets").and_then(Value::as_array) {
        for item in arr {
            let Some(aobj) = item.as_object() else {
                continue;
            };
            let Some(asset_name) = non_empty_str(aobj.get("name")) else {
                continue;
            };
            let Some(raw_url) = non_empty_str(aobj.get("browser_download_url"))
                .or_else(|| non_empty_str(aobj.get("download_url")))
                .or_else(|| non_empty_str(aobj.get("url")))
            else {
                continue;
            };
            let Ok(valid_url) = validate_update_url(&raw_url) else {
                continue;
            };
            let size = aobj.get("size").and_then(Value::as_u64).unwrap_or(0);
            let sha256 = aobj
                .get("digest")
                .or_else(|| aobj.get("sha256"))
                .and_then(Value::as_str)
                .and_then(normalize_sha256);
            all_assets.push(ReleaseAsset {
                name: asset_name,
                size,
                download_url: valid_url.to_string(),
                sha256,
            });
        }
    }

    let installer_asset = all_assets
        .iter()
        .find(|a| {
            let lower = a.name.to_ascii_lowercase();
            lower.starts_with("pipecraft-studio-setup-")
                && lower.ends_with(".exe")
                && is_valid_installer_filename(&a.name)
        })
        .cloned();
    let checksums_asset = all_assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
        .cloned();

    Ok(ReleaseInfo {
        tag_name,
        version,
        name,
        notes,
        html_url,
        published_at,
        installer_asset,
        checksums_asset,
        all_assets,
    })
}

pub fn updates_disabled_by_env() -> bool {
    let Ok(val) = std::env::var("PIPECRAFT_UPDATE_CHECK") else {
        return false;
    };
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "off" | "no"
    )
}

fn read_response_limited(
    resp: reqwest::blocking::Response,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes {
            return Err(format!("{label} exceeded maximum allowed size ({max_bytes} bytes)."));
        }
    }
    let mut buf = Vec::new();
    resp.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading {label}: {e}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!("{label} exceeded maximum allowed size ({max_bytes} bytes)."));
    }
    Ok(buf)
}

fn resolve_primary_update_url() -> Result<reqwest::Url, String> {
    if let Ok(custom) = std::env::var("PIPECRAFT_UPDATE_URL") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return validate_update_url(trimmed);
        }
    }
    if let Ok(repo) = std::env::var("PIPECRAFT_UPDATE_REPO") {
        let trimmed = repo.trim();
        if !trimmed.is_empty() {
            if !is_valid_repo_slug(trimmed) {
                return Err("PIPECRAFT_UPDATE_REPO must be formatted as 'owner/repo'.".into());
            }
            let url = format!("https://api.github.com/repos/{trimmed}/releases/latest");
            return validate_update_url(&url);
        }
    }
    validate_update_url(DEFAULT_RELEASES_API_URL)
}

fn into_check_result(release: ReleaseInfo) -> UpdateCheckResult {
    if is_newer_version(CURRENT_VERSION, &release.version) {
        UpdateCheckResult::UpdateAvailable {
            current_version: CURRENT_VERSION.to_string(),
            release,
        }
    } else {
        UpdateCheckResult::UpToDate {
            current_version: CURRENT_VERSION.to_string(),
            latest_version: release.version.clone(),
            release,
        }
    }
}

fn fetch_primary_release(url: &reqwest::Url) -> Result<ReleaseInfo, String> {
    let client = build_update_client(url, Duration::from_secs(15))?;
    let resp = client
        .get(url.clone())
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .map_err(|e| format!("Could not reach update server: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Update server returned HTTP {}.", resp.status()));
    }
    let bytes = read_response_limited(resp, MAX_METADATA_BYTES, "Update metadata")?;
    let body = String::from_utf8(bytes)
        .map_err(|_| "Update metadata response was not valid UTF-8.".to_string())?;
    parse_release_payload(&body)
}

pub fn check_for_updates_via_console(
    workspace: &Workspace,
    sess: &CloudSession,
) -> Result<UpdateCheckResult, String> {
    if updates_disabled_by_env() {
        return Ok(UpdateCheckResult::Disabled);
    }
    let (client, base_url) = crate::cloud_sync::build_client(
        workspace,
        &sess.console_url,
        &sess.ca_cert_path,
        &sess.compose_file,
    )?;
    let resp = client
        .get(format!("{base_url}/api/updates"))
        .bearer_auth(&sess.access_token)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .map_err(|e| format!("Control Center update check failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "Control Center update endpoint returned HTTP {}.",
            resp.status()
        ));
    }
    let bytes = read_response_limited(resp, MAX_METADATA_BYTES, "Control Center update metadata")?;
    let body = String::from_utf8(bytes)
        .map_err(|_| "Control Center update response was not valid UTF-8.".to_string())?;
    let release = parse_release_payload(&body)?;
    Ok(into_check_result(release))
}

pub fn check_for_updates(
    workspace: &Workspace,
    console_fallback: Option<&CloudSession>,
) -> Result<UpdateCheckResult, String> {
    if updates_disabled_by_env() {
        return Ok(UpdateCheckResult::Disabled);
    }
    let url = resolve_primary_update_url()?;
    match fetch_primary_release(&url) {
        Ok(release) => Ok(into_check_result(release)),
        Err(primary_err) => {
            if let Some(sess) = console_fallback {
                match check_for_updates_via_console(workspace, sess) {
                    Ok(res) => Ok(res),
                    Err(fallback_err) => Err(format!(
                        "{primary_err} Control Center fallback also failed: {fallback_err}"
                    )),
                }
            } else {
                Err(primary_err)
            }
        }
    }
}

struct PartFileGuard {
    path: Option<PathBuf>,
}

impl PartFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for PartFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn fetch_expected_sha256(
    installer: &ReleaseAsset,
    checksums_asset: Option<&ReleaseAsset>,
) -> Result<String, String> {
    let from_asset = installer
        .sha256
        .as_deref()
        .and_then(normalize_sha256);
    if let Some(cs_asset) = checksums_asset {
        let cs_url = validate_update_url(&cs_asset.download_url)?;
        let client = build_update_client(&cs_url, Duration::from_secs(20))?;
        let resp = client
            .get(cs_url)
            .send()
            .map_err(|e| format!("Could not download SHA256SUMS.txt: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "SHA256SUMS.txt request returned HTTP {}.",
                resp.status()
            ));
        }
        let bytes = read_response_limited(resp, MAX_CHECKSUMS_BYTES, "SHA256SUMS.txt")?;
        let text = String::from_utf8(bytes)
            .map_err(|_| "SHA256SUMS.txt was not valid UTF-8.".to_string())?;
        let from_file = parse_sha256sums(&text, &installer.name).ok_or_else(|| {
            format!(
                "SHA256SUMS.txt did not contain a valid SHA-256 entry for '{}'.",
                installer.name
            )
        })?;
        if let Some(asset_hash) = from_asset {
            if asset_hash != from_file {
                return Err(
                    "SHA-256 mismatch between release metadata and SHA256SUMS.txt.".into(),
                );
            }
        }
        return Ok(from_file);
    }
    from_asset.ok_or_else(|| {
        "Release does not provide a SHA-256 digest or SHA256SUMS.txt; refusing to install an unverified binary."
            .into()
    })
}

pub fn download_and_verify_installer(
    release: &ReleaseInfo,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(u64, Option<u64>),
) -> Result<DownloadedInstaller, String> {
    if cancel.load(AtomicOrdering::Relaxed) {
        return Err("Download cancelled.".into());
    }
    let asset = release
        .installer_asset
        .as_ref()
        .ok_or_else(|| "This release does not include a Windows Studio installer asset.".to_string())?;
    if !is_valid_installer_filename(&asset.name) {
        return Err(format!("Refusing unsafe installer filename '{}'.", asset.name));
    }
    let dl_url = validate_update_url(&asset.download_url)?;
    let expected_sha256 = fetch_expected_sha256(asset, release.checksums_asset.as_ref())?;
    if cancel.load(AtomicOrdering::Relaxed) {
        return Err("Download cancelled.".into());
    }

    let dir = std::env::temp_dir().join(UPDATE_DIR_NAME);
    fs::create_dir_all(&dir)
        .map_err(|e| format!("Could not create temporary update directory: {e}"))?;
    let part_path = dir.join(format!("{}.part", asset.name));
    let final_path = dir.join(&asset.name);

    let _ = fs::remove_file(&part_path);
    let mut part_guard = PartFileGuard::new(part_path.clone());
    let mut file: File = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part_path)
        .map_err(|e| format!("Could not create temporary download file: {e}"))?;

    let client = build_update_client(&dl_url, Duration::from_secs(300))?;
    let mut resp = client
        .get(dl_url)
        .send()
        .map_err(|e| format!("Could not download installer: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Installer download returned HTTP {}.", resp.status()));
    }
    if let Some(len) = resp.content_length() {
        if len > MAX_INSTALLER_BYTES {
            return Err("Installer exceeds maximum allowed size (256 MiB).".into());
        }
    }
    let total = resp
        .content_length()
        .or_else(|| (asset.size > 0).then_some(asset.size));
    if let Some(t) = total {
        if t > MAX_INSTALLER_BYTES {
            return Err("Installer exceeds maximum allowed size (256 MiB).".into());
        }
    }

    let mut hasher = DigestContext::new(&SHA256);
    let mut buf = [0u8; DOWNLOAD_CHUNK_BYTES];
    let mut downloaded = 0u64;
    on_progress(0, total);

    loop {
        if cancel.load(AtomicOrdering::Relaxed) {
            return Err("Download cancelled.".into());
        }
        let n = resp
            .read(&mut buf)
            .map_err(|e| format!("Error while downloading installer: {e}"))?;
        if n == 0 {
            break;
        }
        downloaded = downloaded.saturating_add(n as u64);
        if downloaded > MAX_INSTALLER_BYTES {
            return Err("Installer exceeded maximum allowed size (256 MiB).".into());
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n])
            .map_err(|e| format!("Could not write downloaded installer: {e}"))?;
        on_progress(downloaded, total);
    }
    if downloaded == 0 {
        return Err("Downloaded installer file was empty.".into());
    }
    file.sync_all()
        .map_err(|e| format!("Could not flush downloaded installer: {e}"))?;
    drop(file);

    let actual_sha256 = hex_lower(hasher.finish().as_ref());
    if actual_sha256 != expected_sha256 {
        return Err(format!(
            "SHA-256 verification failed for {} (expected {}, got {}).",
            asset.name, expected_sha256, actual_sha256
        ));
    }

    if final_path.exists() {
        let _ = fs::remove_file(&final_path);
    }
    fs::rename(&part_path, &final_path)
        .map_err(|e| format!("Could not finalize downloaded installer: {e}"))?;
    part_guard.disarm();

    Ok(DownloadedInstaller {
        path: final_path,
        sha256: actual_sha256,
        size: downloaded,
    })
}

#[cfg(windows)]
fn to_wide_null(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: *mut std::ffi::c_void,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> *mut std::ffi::c_void;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallPlan {
    pub install_scope: &'static str,
    pub target_dir: Option<PathBuf>,
    pub relaunch_exe: PathBuf,
    pub workspace_arg: Option<PathBuf>,
    pub use_elevation: bool,
    pub no_desktop_icon: bool,
}

pub fn extract_workspace_arg(args: &[String]) -> Option<PathBuf> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--workspace" {
            if let Some(next) = args.get(i + 1) {
                let trimmed = next.trim();
                if !trimmed.is_empty() {
                    return Some(PathBuf::from(trimmed));
                }
            }
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--workspace=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(PathBuf::from(trimmed));
            }
        }
        i += 1;
    }
    None
}

fn dir_matches_prefix(path: &Path, base: &Path) -> bool {
    let norm = |p: &Path| {
        p.to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    let b = norm(base);
    if b.is_empty() {
        return false;
    }
    let p = norm(path);
    p == b || p.starts_with(&format!("{b}\\"))
}

fn is_installed_exe_dir(exe_dir: &Path, program_files: &[PathBuf]) -> bool {
    exe_dir.join(".installed").is_file()
        || exe_dir.join("unins000.exe").is_file()
        || program_files.iter().any(|pf| dir_matches_prefix(exe_dir, pf))
}

fn dir_is_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(
        ".pipecraft-write-probe-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

pub fn plan_auto_install_for(
    exe_path: &Path,
    program_files: &[PathBuf],
    local_app_data: Option<&Path>,
    cli_args: &[String],
    exe_dir_writable: bool,
) -> InstallPlan {
    let exe_dir = exe_path.parent().unwrap_or_else(|| Path::new("."));
    let workspace_arg = extract_workspace_arg(cli_args);
    let installed = is_installed_exe_dir(exe_dir, program_files);
    let under_program_files = program_files.iter().any(|pf| dir_matches_prefix(exe_dir, pf));

    if installed && (under_program_files || !exe_dir_writable) {
        InstallPlan {
            install_scope: "ALLUSERS",
            target_dir: Some(exe_dir.to_path_buf()),
            relaunch_exe: exe_dir.join("PipeCraft-Rust.exe"),
            workspace_arg,
            use_elevation: true,
            no_desktop_icon: false,
        }
    } else if installed {
        InstallPlan {
            install_scope: "CURRENTUSER",
            target_dir: Some(exe_dir.to_path_buf()),
            relaunch_exe: exe_dir.join("PipeCraft-Rust.exe"),
            workspace_arg,
            use_elevation: false,
            no_desktop_icon: false,
        }
    } else {
        let per_user_dir = local_app_data
            .filter(|p| !p.as_os_str().is_empty())
            .map(|lad| lad.join("Programs").join("PipeCraft Studio"))
            .unwrap_or_else(|| exe_dir.to_path_buf());
        InstallPlan {
            install_scope: "CURRENTUSER",
            target_dir: None,
            relaunch_exe: per_user_dir.join("PipeCraft-Rust.exe"),
            workspace_arg,
            use_elevation: false,
            no_desktop_icon: true,
        }
    }
}

pub fn plan_auto_install() -> Result<InstallPlan, String> {
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Could not locate current PipeCraft Studio executable: {e}"))?;
    let program_files: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)"]
        .into_iter()
        .filter_map(std::env::var_os)
        .filter(|v| !v.to_string_lossy().trim().is_empty())
        .map(PathBuf::from)
        .collect();
    let local_app_data = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.to_string_lossy().trim().is_empty())
        .map(PathBuf::from);
    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    let exe_dir_writable = exe_path.parent().is_some_and(dir_is_writable);
    Ok(plan_auto_install_for(
        &exe_path,
        &program_files,
        local_app_data.as_deref(),
        &cli_args,
        exe_dir_writable,
    ))
}

const APPLY_UPDATE_PS1: &str = r#"param(
    [Parameter(Mandatory = $true)][string]$InstallerPath,
    [Parameter(Mandatory = $true)][int]$WaitPid,
    [Parameter(Mandatory = $true)][string]$InstallScope,
    [string]$TargetDir = '',
    [string]$RelaunchExe = '',
    [string]$WorkspaceDir = '',
    [switch]$UseElevation,
    [switch]$NoDesktopIcon
)
$ErrorActionPreference = 'Stop'
try {
    if ($WaitPid -gt 0) {
        Wait-Process -Id $WaitPid -Timeout 20 -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 300

    if (-not (Test-Path -LiteralPath $InstallerPath -PathType Leaf)) {
        exit 1
    }

    $scopeFlag = if ($InstallScope -eq 'ALLUSERS') { '/ALLUSERS' } else { '/CURRENTUSER' }
    $installArgs = @(
        '/SILENT',
        '/SUPPRESSMSGBOXES',
        '/NORESTART',
        '/CLOSEAPPLICATIONS',
        $scopeFlag
    )
    if (-not [string]::IsNullOrWhiteSpace($TargetDir)) {
        $installArgs += "/DIR=`"$TargetDir`""
    }
    if ($NoDesktopIcon) {
        $installArgs += '/MERGETASKS="!desktopicon"'
    }

    $startParams = @{
        FilePath     = $InstallerPath
        ArgumentList = $installArgs
        Wait         = $true
        PassThru     = $true
    }
    if ($UseElevation) {
        $startParams['Verb'] = 'RunAs'
    }

    $proc = Start-Process @startParams
    if ($proc -and $proc.ExitCode -eq 0) {
        $candidates = @()
        if (-not [string]::IsNullOrWhiteSpace($RelaunchExe)) {
            $candidates += $RelaunchExe
        }
        if (-not [string]::IsNullOrWhiteSpace($TargetDir)) {
            $candidates += (Join-Path $TargetDir 'PipeCraft-Rust.exe')
        }
        if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            $candidates += (Join-Path $env:LOCALAPPDATA 'Programs\PipeCraft Studio\PipeCraft-Rust.exe')
        }
        if (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) {
            $candidates += (Join-Path $env:ProgramFiles 'PipeCraft Studio\PipeCraft-Rust.exe')
        }

        $exeToLaunch = $null
        foreach ($cand in $candidates) {
            if (-not [string]::IsNullOrWhiteSpace($cand) -and (Test-Path -LiteralPath $cand -PathType Leaf)) {
                $exeToLaunch = $cand
                break
            }
        }
        if ($exeToLaunch) {
            if (-not [string]::IsNullOrWhiteSpace($WorkspaceDir)) {
                Start-Process -FilePath $exeToLaunch -ArgumentList @('--workspace', "`"$WorkspaceDir`"") | Out-Null
            } else {
                Start-Process -FilePath $exeToLaunch | Out-Null
            }
        }
    }
} catch {
    exit 1
} finally {
    if ($PSCommandPath) {
        Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
    }
}
"#;

fn write_update_helper_script(dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("Could not prepare temporary update directory: {e}"))?;
    let script_path = dir.join(format!("apply-update-{}.ps1", std::process::id()));
    let mut bytes = Vec::with_capacity(APPLY_UPDATE_PS1.len());
    bytes.extend_from_slice(APPLY_UPDATE_PS1.as_bytes());
    let mut file = File::create(&script_path)
        .map_err(|e| format!("Could not write update helper script: {e}"))?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("Could not flush update helper script: {e}"))?;
    Ok(script_path)
}

fn validate_safe_ps_arg(label: &str, value: &str) -> Result<(), String> {
    if value.contains('"') || value.chars().any(char::is_control) {
        return Err(format!(
            "Refusing to run automatic update because {label} contains invalid characters."
        ));
    }
    Ok(())
}

pub fn launch_auto_install(installer_path: &Path) -> Result<(), String> {
    if !installer_path.is_file() {
        return Err("Downloaded installer file was not found.".into());
    }
    let is_exe = installer_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    if !is_exe {
        return Err("Refusing to launch a non-.exe update file.".into());
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;

        let installer_str = installer_path.to_string_lossy();
        validate_safe_ps_arg("installer path", &installer_str)?;

        let plan = plan_auto_install()?;
        let relaunch_str = plan.relaunch_exe.to_string_lossy();
        validate_safe_ps_arg("relaunch executable path", &relaunch_str)?;
        if let Some(ref td) = plan.target_dir {
            validate_safe_ps_arg("target directory", &td.to_string_lossy())?;
        }
        if let Some(ref ws) = plan.workspace_arg {
            validate_safe_ps_arg("workspace directory", &ws.to_string_lossy())?;
        }

        let helper_dir = installer_path
            .parent()
            .ok_or_else(|| "Installer path has no parent directory.".to_string())?;
        let script_path = write_update_helper_script(helper_dir)?;

        let mut cmd = Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
        ])
        .arg(&script_path)
        .arg("-InstallerPath")
        .arg(installer_path)
        .arg("-WaitPid")
        .arg(std::process::id().to_string())
        .arg("-InstallScope")
        .arg(plan.install_scope);
        if let Some(ref td) = plan.target_dir {
            cmd.arg("-TargetDir").arg(td);
        }
        cmd.arg("-RelaunchExe").arg(&plan.relaunch_exe);
        if let Some(ref ws) = plan.workspace_arg {
            cmd.arg("-WorkspaceDir").arg(ws);
        }
        if plan.use_elevation {
            cmd.arg("-UseElevation");
        }
        if plan.no_desktop_icon {
            cmd.arg("-NoDesktopIcon");
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);

        if let Err(err) = cmd.spawn() {
            let _ = fs::remove_file(&script_path);
            return Err(format!("Could not start automatic updater: {err}"));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = installer_path;
        Err(
            "Direct in-app updates are supported on Windows. Please open the release page to update."
                .into(),
        )
    }
}

pub fn launch_installer(path: &Path) -> Result<(), String> {
    if !path.is_file() {
        return Err("Downloaded installer file was not found.".into());
    }
    let is_exe = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    if !is_exe {
        return Err("Refusing to launch a non-.exe update file.".into());
    }
    #[cfg(windows)]
    {
        const SW_SHOWNORMAL: i32 = 1;
        let op = to_wide_null(std::ffi::OsStr::new("open"));
        let file = to_wide_null(path.as_os_str());
        let dir = path.parent().map(|p| to_wide_null(p.as_os_str()));
        let dir_ptr = dir.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
        let ret = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                dir_ptr,
                SW_SHOWNORMAL,
            )
        };
        if (ret as isize) <= 32 {
            return Err(format!(
                "Could not launch installer (ShellExecuteW returned {}).",
                ret as isize
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err(
            "Direct installer launch is supported on Windows. Please open the release page to update."
                .into(),
        )
    }
}

pub fn open_release_url(url: &str) -> Result<(), String> {
    let parsed = validate_update_url(url)?;
    #[cfg(windows)]
    {
        const SW_SHOWNORMAL: i32 = 1;
        let op = to_wide_null(std::ffi::OsStr::new("open"));
        let target = to_wide_null(std::ffi::OsStr::new(parsed.as_str()));
        let ret = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if (ret as isize) <= 32 {
            return Err(format!(
                "Could not open release page (ShellExecuteW returned {}).",
                ret as isize
            ));
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(parsed.as_str())
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Could not open release page: {e}"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(parsed.as_str())
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Could not open release page: {e}"))
    }
}

pub fn is_current_exe_installed() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Some(dir) = exe.parent() else {
        return false;
    };
    if dir.join(".installed").is_file() || dir.join("unins000.exe").is_file() {
        return true;
    }
    #[cfg(windows)]
    {
        let exe_lower = exe.to_string_lossy().to_ascii_lowercase();
        for var in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Ok(base) = std::env::var(var) {
                let base_lower = base.trim().trim_end_matches(['\\', '/']).to_ascii_lowercase();
                if !base_lower.is_empty()
                    && (exe_lower == base_lower
                        || exe_lower.starts_with(&format!("{base_lower}\\")))
                {
                    return true;
                }
            }
        }
    }
    false
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::{Mutex, OnceLock};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn sha256_hex(data: &[u8]) -> String {
        let mut ctx = DigestContext::new(&SHA256);
        ctx.update(data);
        hex_lower(ctx.finish().as_ref())
    }

    fn temp_workspace(tag: &str) -> (PathBuf, Workspace) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("pipecraft-updater-{tag}-{nanos}"));
        let ws = Workspace::open(&dir).expect("create temp workspace");
        (dir, ws)
    }

    fn spawn_http_server(
        routes: Vec<(String, String, Vec<u8>)>,
    ) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let expected_requests = routes.len();
        let handle = thread::spawn(move || {
            for _ in 0..expected_requests {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                loop {
                    let mut hdr = String::new();
                    if reader.read_line(&mut hdr).unwrap_or(0) == 0
                        || hdr == "\r\n"
                        || hdr == "\n"
                    {
                        break;
                    }
                }
                let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                if let Some((_, content_type, body)) = routes.iter().find(|(p, _, _)| p == path) {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(body);
                } else {
                    let msg = b"not found";
                    let head = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        msg.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(msg);
                }
                let _ = stream.flush();
            }
        });
        (format!("http://127.0.0.1:{}", addr.port()), handle)
    }

    #[test]
    fn semver_parsing_and_ordering_edge_cases() {
        assert_eq!(parse_semver("0.1.0"), parse_semver("v0.1.0"));
        assert_eq!(parse_semver("V1.2.3+build.42"), parse_semver("1.2.3"));
        assert!(parse_semver("1.2").is_none());
        assert!(parse_semver("1.2.3.4").is_none());
        assert!(parse_semver("1.2.3-").is_none());
        assert!(parse_semver("1.2.x").is_none());
        assert!(parse_semver("").is_none());

        assert!(is_newer_version("0.1.0", "0.1.1"));
        assert!(is_newer_version("0.1.0", "v0.2.0"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
        assert!(!is_newer_version("1.0.0", "1.0.0+build.99"));
        // SemVer 2.0 prerelease rules
        assert!(parse_semver("1.0.0-alpha").unwrap() < parse_semver("1.0.0").unwrap());
        assert!(parse_semver("1.0.0-alpha").unwrap() < parse_semver("1.0.0-alpha.1").unwrap());
        assert!(parse_semver("1.0.0-2").unwrap() < parse_semver("1.0.0-10").unwrap());
        assert!(parse_semver("1.0.0-10").unwrap() < parse_semver("1.0.0-alpha").unwrap());
        assert!(is_newer_version("1.0.0-rc.1", "1.0.0"));
        assert!(!is_newer_version("1.0.0", "1.0.0-rc.1"));
    }

    #[test]
    fn url_validation_enforces_https_or_loopback() {
        assert!(validate_update_url("https://api.github.com/repos/a/b/releases/latest").is_ok());
        assert!(validate_update_url("http://127.0.0.1:8080/releases").is_ok());
        assert!(validate_update_url("http://localhost:9000/a").is_ok());
        assert!(validate_update_url("http://[::1]:9000/a").is_ok());

        assert!(validate_update_url("http://example.com/update.exe").is_err());
        assert!(validate_update_url("https://user:pass@github.com/a").is_err());
        assert!(validate_update_url("https://@github.com/a").is_err());
        assert!(validate_update_url("ftp://github.com/a").is_err());
        assert!(validate_update_url("file:///C:/evil.exe").is_err());
        assert!(validate_update_url("https://github.com\\evil").is_err());
        assert!(validate_update_url("https://github.com/a\nb").is_err());
    }

    #[test]
    fn parse_sha256sums_supports_text_and_binary_modes() {
        let h1 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let h2 = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
        let sums = format!(
            "# comment\n{h1}  pipecraft-studio-setup-0.2.0.exe\n{h2} *./PipeCraft-Other.exe\n"
        );
        assert_eq!(
            parse_sha256sums(&sums, "PipeCraft-Studio-Setup-0.2.0.exe").as_deref(),
            Some(h1)
        );
        assert_eq!(
            parse_sha256sums(&sums, "pipecraft-other.exe").as_deref(),
            Some(h2.to_ascii_lowercase().as_str())
        );
        assert!(parse_sha256sums(&sums, "missing.exe").is_none());
        assert!(parse_sha256sums("deadbeef  pipecraft-studio-setup-0.2.0.exe", "pipecraft-studio-setup-0.2.0.exe").is_none());
    }

    #[test]
    fn parse_release_payload_handles_github_console_and_manifest_formats() {
        let h = "a".repeat(64);
        let gh = serde_json::json!({
            "tag_name": "v1.2.3",
            "name": "PipeCraft Studio 1.2.3",
            "body": "## Highlights\n- Faster joins",
            "html_url": "https://github.com/hstpark/PipeCraft-Rust/releases/tag/v1.2.3",
            "published_at": "2026-12-01T12:00:00Z",
            "draft": false,
            "prerelease": false,
            "assets": [
                {
                    "name": "PipeCraft-Studio-Setup-1.2.3.exe",
                    "size": 12345,
                    "browser_download_url": "https://github.com/hstpark/PipeCraft-Rust/releases/download/v1.2.3/PipeCraft-Studio-Setup-1.2.3.exe",
                    "digest": format!("sha256:{h}")
                },
                {
                    "name": "SHA256SUMS.txt",
                    "size": 128,
                    "browser_download_url": "https://github.com/hstpark/PipeCraft-Rust/releases/download/v1.2.3/SHA256SUMS.txt"
                },
                {
                    "name": "unsafe.exe",
                    "size": 99,
                    "browser_download_url": "http://evil.example.org/unsafe.exe"
                }
            ]
        })
        .to_string();
        let parsed = parse_release_payload(&gh).expect("github json parses");
        assert_eq!(parsed.version, "1.2.3");
        assert_eq!(parsed.tag_name, "v1.2.3");
        assert_eq!(parsed.all_assets.len(), 2, "unsafe http asset dropped");
        assert_eq!(parsed.installer_asset.as_ref().unwrap().sha256.as_deref(), Some(h.as_str()));
        assert!(parsed.checksums_asset.is_some());

        // Control Center /api/updates wrapper
        let cc = serde_json::json!({
            "available": true,
            "release": {
                "tag_name": "v1.3.0",
                "notes": "Enterprise update",
                "assets": []
            }
        })
        .to_string();
        let parsed_cc = parse_release_payload(&cc).expect("control center json parses");
        assert_eq!(parsed_cc.version, "1.3.0");
        assert_eq!(parsed_cc.html_url, DEFAULT_RELEASES_PAGE_URL);

        // Simple custom manifest
        let manifest = serde_json::json!({
            "version": "2.0.0",
            "notes": "- Major release",
            "release_url": "https://example.org/releases/2.0.0",
            "assets": [{
                "name": "pipecraft-studio-setup-2.0.0.exe",
                "size": 2048,
                "download_url": "https://example.org/pipecraft-studio-setup-2.0.0.exe",
                "sha256": h
            }]
        })
        .to_string();
        let parsed_m = parse_release_payload(&manifest).expect("manifest parses");
        assert_eq!(parsed_m.version, "2.0.0");
        assert_eq!(parsed_m.tag_name, "v2.0.0");
        assert!(parsed_m.installer_asset.is_some());

        // Draft and prerelease rejection
        assert!(parse_release_payload(r#"{"tag_name":"v2.0.0","draft":true}"#).is_err());
        assert!(parse_release_payload(r#"{"tag_name":"v2.0.0","prerelease":true}"#).is_err());
        assert!(parse_release_payload(r#"{"release":{"tag_name":"v2.0.0","draft":true}}"#).is_err());
    }

    #[test]
    fn update_prefs_round_trip() {
        let (dir, ws) = temp_workspace("prefs");
        let defaults = load_update_prefs(&ws);
        assert!(defaults.auto_check);
        assert!(defaults.skipped_version.is_empty());
        assert!(defaults.last_checked_at.is_none());

        let prefs = UpdatePrefs {
            auto_check: false,
            skipped_version: "0.9.0".into(),
            last_checked_at: Some(1_700_000_000),
        };
        save_update_prefs(&ws, &prefs).expect("save prefs");
        let loaded = load_update_prefs(&ws);
        assert!(!loaded.auto_check);
        assert_eq!(loaded.skipped_version, "0.9.0");
        assert_eq!(loaded.last_checked_at, Some(1_700_000_000));

        drop(ws);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mock_http_check_and_download_verify_and_cleanup() {
        let _guard = env_lock();
        let (dir, ws) = temp_workspace("http");

        let payload = b"MZfake-installer-payload-bytes-0123456789".to_vec();
        let good_sha = sha256_hex(&payload);
        let installer_name = format!(
            "pipecraft-studio-setup-9.9.9-{}.exe",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let sums = format!("{good_sha}  {installer_name}\n");

        // 1. Check-for-updates via PIPECRAFT_UPDATE_URL
        let release_json_for = |base: &str, digest_override: Option<&str>| {
            let mut installer = serde_json::json!({
                "name": installer_name,
                "size": payload.len() as u64,
                "browser_download_url": format!("{base}/dl/{installer_name}")
            });
            if let Some(d) = digest_override {
                installer["digest"] = serde_json::json!(format!("sha256:{d}"));
            }
            serde_json::json!({
                "tag_name": "v9.9.9",
                "name": "PipeCraft Studio 9.9.9",
                "body": "# New\n- Mock update",
                "html_url": format!("{base}/release"),
                "published_at": "2026-12-27T00:00:00Z",
                "assets": [
                    installer,
                    {
                        "name": "SHA256SUMS.txt",
                        "size": sums.len() as u64,
                        "browser_download_url": format!("{base}/dl/SHA256SUMS.txt")
                    }
                ]
            })
            .to_string()
        };

        let meta_body = release_json_for("https://github.com/hstpark/PipeCraft-Rust", Some(&good_sha));
        let (base_check, h_check) = spawn_http_server(vec![(
            "/latest".into(),
            "application/json".into(),
            meta_body.into_bytes(),
        )]);
        std::env::set_var("PIPECRAFT_UPDATE_URL", format!("{base_check}/latest"));
        std::env::remove_var("PIPECRAFT_UPDATE_CHECK");
        let check_res = check_for_updates(&ws, None).expect("check_for_updates ok");
        std::env::remove_var("PIPECRAFT_UPDATE_URL");
        h_check.join().unwrap();

        match check_res {
            UpdateCheckResult::UpdateAvailable { release, .. } => {
                assert_eq!(release.version, "9.9.9");
            }
            other => panic!("expected UpdateAvailable, got {other:?}"),
        }

        // 2. Successful download + SHA-256 verification via SHA256SUMS.txt
        let (base_ok, h_ok) = spawn_http_server(vec![
            ("/dl/SHA256SUMS.txt".into(), "text/plain".into(), sums.clone().into_bytes()),
            (
                format!("/dl/{installer_name}"),
                "application/octet-stream".into(),
                payload.clone(),
            ),
        ]);
        let rel_ok = parse_release_payload(&release_json_for(&base_ok, Some(&good_sha))).unwrap();
        let cancel = AtomicBool::new(false);
        let mut last_seen = 0u64;
        let downloaded = download_and_verify_installer(&rel_ok, &cancel, |done, _| {
            last_seen = done;
        })
        .expect("download and verify should succeed");
        h_ok.join().unwrap();

        assert_eq!(downloaded.sha256, good_sha);
        assert_eq!(downloaded.size, payload.len() as u64);
        assert_eq!(last_seen, payload.len() as u64);
        assert!(downloaded.path.is_file());
        let _ = fs::remove_file(&downloaded.path);

        // 3. Mismatch cleanup: server returns corrupted bytes; .part must be removed
        let bad_name = format!(
            "pipecraft-studio-setup-9.9.8-bad-{}.exe",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let bad_sums = format!("{good_sha}  {bad_name}\n");
        let (base_bad, h_bad) = spawn_http_server(vec![
            (
                "/dl/SHA256SUMS.txt".into(),
                "text/plain".into(),
                bad_sums.into_bytes(),
            ),
            (
                format!("/dl/{bad_name}"),
                "application/octet-stream".into(),
                b"corrupted-bytes".to_vec(),
            ),
        ]);
        let bad_json = serde_json::json!({
            "tag_name": "v9.9.8",
            "assets": [
                {
                    "name": bad_name,
                    "size": 15,
                    "browser_download_url": format!("{base_bad}/dl/{bad_name}")
                },
                {
                    "name": "SHA256SUMS.txt",
                    "size": 80,
                    "browser_download_url": format!("{base_bad}/dl/SHA256SUMS.txt")
                }
            ]
        })
        .to_string();
        let rel_bad = parse_release_payload(&bad_json).unwrap();
        let err = download_and_verify_installer(&rel_bad, &cancel, |_, _| {})
            .expect_err("hash mismatch must fail");
        h_bad.join().unwrap();

        assert!(err.contains("SHA-256"), "unexpected error: {err}");
        let temp_dir = std::env::temp_dir().join(UPDATE_DIR_NAME);
        assert!(!temp_dir.join(format!("{bad_name}.part")).exists());
        assert!(!temp_dir.join(&bad_name).exists());

        drop(ws);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_workspace_arg_supports_space_and_equals_forms() {
        let args = vec!["--workspace".into(), r"C:\My Workspace\App".into()];
        assert_eq!(
            extract_workspace_arg(&args),
            Some(PathBuf::from(r"C:\My Workspace\App"))
        );

        let args_eq = vec![r"--workspace=D:\PipeCraft WS".into()];
        assert_eq!(
            extract_workspace_arg(&args_eq),
            Some(PathBuf::from(r"D:\PipeCraft WS"))
        );

        assert_eq!(extract_workspace_arg(&["--other".into()]), None);
    }

    #[test]
    fn plan_auto_install_handles_all_users_per_user_and_portable() {
        let pf = vec![PathBuf::from(r"C:\Program Files")];
        let lad = Path::new(r"C:\Users\alice\AppData\Local");
        let ws_args = vec!["--workspace".into(), r"D:\Work Space".into()];

        // All-users Program Files install -> elevated ALLUSERS targeting exe dir
        let all_users = plan_auto_install_for(
            Path::new(r"C:\Program Files\PipeCraft Studio\PipeCraft-Rust.exe"),
            &pf,
            Some(lad),
            &ws_args,
            true,
        );
        assert_eq!(all_users.install_scope, "ALLUSERS");
        assert_eq!(
            all_users.target_dir,
            Some(PathBuf::from(r"C:\Program Files\PipeCraft Studio"))
        );
        assert_eq!(
            all_users.relaunch_exe,
            PathBuf::from(r"C:\Program Files\PipeCraft Studio\PipeCraft-Rust.exe")
        );
        assert_eq!(all_users.workspace_arg, Some(PathBuf::from(r"D:\Work Space")));
        assert!(all_users.use_elevation);
        assert!(!all_users.no_desktop_icon);

        // Per-user writable install (marker .installed) -> unelevated CURRENTUSER targeting exe dir
        let (pu_dir, _pu_ws) = temp_workspace("plan-per-user");
        fs::write(pu_dir.join(".installed"), "installed\n").unwrap();
        let per_user = plan_auto_install_for(
            &pu_dir.join("PipeCraft-Rust.exe"),
            &pf,
            Some(lad),
            &ws_args,
            true,
        );
        assert_eq!(per_user.install_scope, "CURRENTUSER");
        assert_eq!(per_user.target_dir, Some(pu_dir.clone()));
        assert_eq!(per_user.relaunch_exe, pu_dir.join("PipeCraft-Rust.exe"));
        assert!(!per_user.use_elevation);
        assert!(!per_user.no_desktop_icon);

        // Non-writable install dir outside Program Files -> elevated ALLUSERS
        let ro_installed = plan_auto_install_for(
            &pu_dir.join("PipeCraft-Rust.exe"),
            &pf,
            Some(lad),
            &[],
            false,
        );
        assert_eq!(ro_installed.install_scope, "ALLUSERS");
        assert!(ro_installed.use_elevation);
        let _ = fs::remove_dir_all(&pu_dir);

        // Portable mode -> unelevated CURRENTUSER to default per-user dir, skip desktop icon
        let (port_dir, _port_ws) = temp_workspace("plan-portable");
        let portable = plan_auto_install_for(
            &port_dir.join("PipeCraft-Rust.exe"),
            &pf,
            Some(lad),
            &ws_args,
            true,
        );
        assert_eq!(portable.install_scope, "CURRENTUSER");
        assert_eq!(portable.target_dir, None);
        assert_eq!(
            portable.relaunch_exe,
            lad.join("Programs")
                .join("PipeCraft Studio")
                .join("PipeCraft-Rust.exe")
        );
        assert!(!portable.use_elevation);
        assert!(portable.no_desktop_icon);
        assert_eq!(portable.workspace_arg, Some(PathBuf::from(r"D:\Work Space")));
        let _ = fs::remove_dir_all(&port_dir);
    }

    #[test]
    fn write_update_helper_script_creates_parameterized_ps1() {
        let (dir, _ws) = temp_workspace("ps1-helper");
        let path = write_update_helper_script(&dir).expect("write helper script");
        assert!(path.is_file());
        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("$InstallerPath"));
        assert!(content.contains("/SILENT"));
        assert!(content.contains("/SUPPRESSMSGBOXES"));
        assert!(content.contains("Remove-Item -LiteralPath $PSCommandPath"));
        let _ = fs::remove_dir_all(&dir);
    }
}
