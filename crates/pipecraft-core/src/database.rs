use crate::db_schema::{
    column_type, compare_schema, create_type, DbColumnSpec, DbSchemaReport, TargetColumns,
};
use crate::db_schema_history::DbSchemaHistory;
use crate::error::{CancelFlag, FlowError, FlowResult};
use crate::odbc_ffi;
use crate::project::Step;
use crate::table::{Snapshot, Table, MAX_COLUMNS, MAX_ROWS};
use crate::workspace::{check_name, Workspace};
use ahash::{AHashMap, AHashSet};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::time::Instant;

pub const PROVIDERS: &[&str] = &["SQL Server", "PostgreSQL", "MySQL", "ODBC"];

pub const COMMON_DRIVERS: &[&str] = &[
    "",
    "PostgreSQL Unicode(x64)",
    "PostgreSQL Unicode",
    "MySQL ODBC 9.3 Unicode Driver",
    "MySQL ODBC 9.2 Unicode Driver",
    "MySQL ODBC 9.1 Unicode Driver",
    "MySQL ODBC 9.0 Unicode Driver",
    "MySQL ODBC 8.4 Unicode Driver",
    "MySQL ODBC 8.0 Unicode Driver",
    "MariaDB ODBC 3.2 Driver",
    "MariaDB ODBC 3.1 Driver",
    "ODBC Driver 18 for SQL Server",
    "ODBC Driver 17 for SQL Server",
    "SQL Server",
    "SQLite3 ODBC Driver",
];

#[cfg(windows)]
const POSTGRES_DRIVERS: &[&str] = &[
    "PostgreSQL Unicode(x64)",
    "PostgreSQL Unicode",
];

#[cfg(not(windows))]
const POSTGRES_DRIVERS: &[&str] = &[
    "PostgreSQL Unicode",
    "PostgreSQL Unicode(x64)",
];

const MYSQL_DRIVERS: &[&str] = &[
    "MySQL ODBC 9.3 Unicode Driver",
    "MySQL ODBC 9.2 Unicode Driver",
    "MySQL ODBC 9.1 Unicode Driver",
    "MySQL ODBC 9.0 Unicode Driver",
    "MySQL ODBC 8.4 Unicode Driver",
    "MySQL ODBC 8.0 Unicode Driver",
    "MariaDB ODBC 3.2 Driver",
    "MariaDB ODBC 3.1 Driver",
];

const SQLSERVER_DRIVERS: &[&str] = &[
    "ODBC Driver 18 for SQL Server",
    "ODBC Driver 17 for SQL Server",
    "SQL Server",
];

const DPAPI_ENTROPY: &[u8] = b"FlowLocal.DbConnection.v1";

fn default_version() -> i32 {
    1
}
fn default_provider() -> String {
    "PostgreSQL".to_string()
}
fn default_host() -> String {
    "localhost".to_string()
}
fn default_tls() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DbProfile {
    #[serde(default = "default_version")]
    pub version: i32,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_provider")]
    pub provider: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub driver: String,
    #[serde(default = "default_host", skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub port: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub database: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(
        rename = "protectedPassword",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub protected_password: String,
    #[serde(
        default,
        alias = "passwordEnv",
        skip_serializing_if = "String::is_empty"
    )]
    pub password_env: String,
    #[serde(rename = "integratedAuth", default)]
    pub integrated_auth: bool,
    #[serde(rename = "useTls", default = "default_tls")]
    pub use_tls: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub extra: String,

    #[serde(skip)]
    pub plain_password: String,
}

impl Default for DbProfile {
    fn default() -> Self {
        Self {
            version: 1,
            name: String::new(),
            provider: "PostgreSQL".to_string(),
            driver: String::new(),
            host: "localhost".to_string(),
            port: "5432".to_string(),
            database: String::new(),
            username: String::new(),
            protected_password: String::new(),
            password_env: String::new(),
            integrated_auth: false,
            use_tls: true,
            extra: String::new(),
            plain_password: String::new(),
        }
    }
}

impl DbProfile {
    pub fn validate(&self) -> FlowResult<()> {
        if self.version != 1 {
            return Err(FlowError::invalid("Unsupported database connection version."));
        }
        check_name(&self.name)?;
        if !PROVIDERS.contains(&self.provider.as_str()) {
            return Err(FlowError::invalid(
                "Choose SQL Server, PostgreSQL, MySQL or ODBC.",
            ));
        }
        check_field(&self.driver, "Driver / DSN", 256)?;
        check_field(&self.host, "Host / Server", 256)?;
        check_field(&self.port, "Port", 16)?;
        check_field(&self.database, "Database", 256)?;
        check_field(&self.username, "Username", 256)?;
        check_field(&self.password_env, "Password environment variable", 128)?;
        if !self.password_env.trim().is_empty() {
            let env_name = self.password_env.trim();
            let valid = env_name.bytes().enumerate().all(|(i, b)| match i {
                0 => b.is_ascii_alphabetic() || b == b'_',
                _ => b.is_ascii_alphanumeric() || b == b'_',
            });
            if !valid {
                return Err(FlowError::invalid(
                    "Password environment variable must be a valid identifier (letters, digits, underscores).",
                ));
            }
        }
        check_field(&self.extra, "Additional parameters", 512)?;
        if self.plain_password.chars().count() > 512 || self.plain_password.contains('\0') {
            return Err(FlowError::invalid("Check the password setting."));
        }
        if !self.port.trim().is_empty() {
            let p: u16 = self.port.trim().parse().map_err(|_| {
                FlowError::invalid("Port must be a number from 1 to 65535.")
            })?;
            if p == 0 {
                return Err(FlowError::invalid("Port must be a number from 1 to 65535."));
            }
        }
        if self.provider == "ODBC" {
            if self.driver.trim().is_empty() && self.extra.trim().is_empty() {
                return Err(FlowError::invalid(
                    "Enter an ODBC Driver name, DSN=... or connection parameters.",
                ));
            }
        } else if self.host.trim().is_empty() {
            return Err(FlowError::invalid("Enter a host or server name."));
        }
        Ok(())
    }

    pub fn protect_secret(&mut self) -> FlowResult<()> {
        if self.plain_password.is_empty() {
            self.protected_password.clear();
            return Ok(());
        }
        let cipher = dpapi::protect(self.plain_password.as_bytes(), DPAPI_ENTROPY)?;
        self.protected_password = base64_encode(&cipher);
        Ok(())
    }

    pub fn unprotect_secret(&mut self) {
        if self.protected_password.is_empty() {
            self.plain_password.clear();
            return;
        }
        let Ok(cipher) = base64_decode(&self.protected_password) else {
            self.plain_password.clear();
            return;
        };
        match dpapi::unprotect(&cipher, DPAPI_ENTROPY) {
            Ok(bytes) => {
                self.plain_password = String::from_utf8(bytes).unwrap_or_default();
            }
            Err(_) => {
                // Saved on another user profile or machine; prompt user to re-enter password.
                self.plain_password.clear();
            }
        }
    }

    /// Resolve the password for opening a connection without modifying serialized fields.
    /// When `password_env` is set, the password is read from that environment variable.
    pub fn resolve_password(&self) -> FlowResult<String> {
        let env_name = self.password_env.trim();
        if !env_name.is_empty() {
            let val = std::env::var(env_name).map_err(|_| {
                FlowError::invalid(format!(
                    "Database password environment variable '{}' is not set.",
                    env_name
                ))
            })?;
            if val.chars().count() > 512 || val.contains('\0') {
                return Err(FlowError::invalid(format!(
                    "Database password environment variable '{}' has an invalid value.",
                    env_name
                )));
            }
            return Ok(val);
        }
        Ok(self.plain_password.clone())
    }

    pub fn serialize(&self) -> FlowResult<Vec<u8>> {
        self.validate()?;
        let mut disk = self.clone();
        if !disk.password_env.trim().is_empty() {
            // Never persist resolved env-var passwords or stale ciphertext when password_env is used.
            disk.plain_password.clear();
            disk.protected_password.clear();
        } else {
            disk.protect_secret()?;
            disk.plain_password.clear();
        }
        serde_json::to_vec_pretty(&disk).map_err(|e| FlowError::invalid(e.to_string()))
    }

    pub fn deserialize(bytes: &[u8]) -> FlowResult<Self> {
        let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
        let mut profile: DbProfile = serde_json::from_slice(bytes)
            .map_err(|_| FlowError::invalid("The database connection file is invalid."))?;
        profile.unprotect_secret();
        profile.validate()?;
        Ok(profile)
    }

    /// Load a `DbProfile` from disk. On Unix, files containing a stored `protectedPassword`
    /// (which has no DPAPI protection outside Windows) must have owner-only permissions (`0600`).
    pub fn from_file(path: &std::path::Path) -> FlowResult<Self> {
        let bytes = std::fs::read(path)?;
        let stripped = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
        let mut profile: DbProfile = serde_json::from_slice(stripped)
            .map_err(|_| FlowError::invalid("The database connection file is invalid."))?;
        #[cfg(unix)]
        if !profile.protected_password.is_empty() {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)?.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(FlowError::invalid(
                    "Connection profile with stored password must have owner-only permissions (no group/other bits).",
                ));
            }
        }
        profile.unprotect_secret();
        profile.validate()?;
        Ok(profile)
    }
}

fn check_field(value: &str, label: &str, max: usize) -> FlowResult<()> {
    if value.chars().count() > max
        || value.contains('\0')
        || value.contains('\r')
        || value.contains('\n')
    {
        return Err(FlowError::invalid(format!("Check the {} setting.", label)));
    }
    Ok(())
}

pub fn default_port(provider: &str) -> &'static str {
    match provider {
        "SQL Server" => "1433",
        "PostgreSQL" => "5432",
        "MySQL" => "3306",
        _ => "",
    }
}

pub fn safe_summary(profile: &DbProfile) -> String {
    let target = if !profile.host.trim().is_empty() {
        let mut t = profile.host.trim().to_string();
        if !profile.port.trim().is_empty() {
            t.push(':');
            t.push_str(profile.port.trim());
        }
        if !profile.database.trim().is_empty() {
            t.push('/');
            t.push_str(profile.database.trim());
        }
        t
    } else if !profile.driver.trim().is_empty() {
        profile.driver.trim().to_string()
    } else {
        "Custom parameters".to_string()
    };
    format!("{} · {}", profile.provider, target)
}

fn odbc_escape(v: &str) -> String {
    let needs_braces = v.contains([';', '{', '}', '=', '[', ']'])
        || v.chars().next().is_some_and(char::is_whitespace)
        || v.chars().last().is_some_and(char::is_whitespace);
    if needs_braces {
        format!("{{{}}}", v.replace('}', "}}"))
    } else {
        v.to_string()
    }
}

fn parse_extra_params(extra: &str) -> FlowResult<Vec<(String, String)>> {
    let mut pairs = Vec::new();
    if extra.trim().is_empty() {
        return Ok(pairs);
    }
    for segment in extra.split(';') {
        if segment.trim().is_empty() {
            continue;
        }
        let Some(eq) = segment.find('=') else {
            return Err(FlowError::invalid(
                "Additional parameters must use Key=Value separated by semicolons.",
            ));
        };
        let k = segment[..eq].trim();
        let v = segment[eq + 1..].trim();
        if k.is_empty() {
            return Err(FlowError::invalid(
                "Additional parameters must use Key=Value separated by semicolons.",
            ));
        }
        pairs.push((k.to_string(), v.to_string()));
    }
    Ok(pairs)
}

pub fn build_connection_string(
    profile: &DbProfile,
    driver_override: Option<&str>,
) -> FlowResult<String> {
    profile.validate()?;
    let mut parts: Vec<(String, String)> = Vec::new();
    let driver = driver_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| profile.driver.trim());

    let resolved_driver = if !driver.is_empty() {
        driver
    } else if profile.provider == "PostgreSQL" {
        POSTGRES_DRIVERS[0]
    } else if profile.provider == "MySQL" {
        MYSQL_DRIVERS[0]
    } else if profile.provider == "SQL Server" {
        SQLSERVER_DRIVERS[0]
    } else {
        ""
    };

    if profile.provider == "ODBC"
        && driver
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case("DSN="))
    {
        parts.push(("DSN".into(), driver.get(4..).unwrap_or("").trim().to_string()));
    } else if !resolved_driver.is_empty() {
        parts.push((
            "Driver".into(),
            format!("{{{}}}", resolved_driver.trim_matches(|c| c == '{' || c == '}')),
        ));
    }

    if profile.provider == "SQL Server" {
        let host = profile.host.trim();
        let port = profile.port.trim();
        let server = if !port.is_empty() && !host.contains(',') && !host.contains('\\') {
            format!("{},{}", host, port)
        } else {
            host.to_string()
        };
        if !server.is_empty() {
            parts.push(("Server".into(), server));
        }
        if !profile.database.trim().is_empty() {
            parts.push(("Database".into(), profile.database.trim().to_string()));
        }
        if profile.integrated_auth {
            parts.push(("Trusted_Connection".into(), "Yes".into()));
        } else {
            if !profile.username.trim().is_empty() {
                parts.push(("Uid".into(), profile.username.trim().to_string()));
            }
            if !profile.plain_password.is_empty() {
                parts.push(("Pwd".into(), profile.plain_password.clone()));
            }
        }
        if resolved_driver.contains("ODBC Driver 1") || resolved_driver.contains("ODBC Driver 2") {
            parts.push(("Encrypt".into(), if profile.use_tls { "yes".into() } else { "no".into() }));
            parts.push(("TrustServerCertificate".into(), "yes".into()));
        }
    } else {
        if !profile.host.trim().is_empty() {
            parts.push(("Server".into(), profile.host.trim().to_string()));
        }
        let port = if profile.port.trim().is_empty() {
            default_port(&profile.provider)
        } else {
            profile.port.trim()
        };
        if !port.is_empty() {
            parts.push(("Port".into(), port.to_string()));
        }
        if !profile.database.trim().is_empty() {
            parts.push(("Database".into(), profile.database.trim().to_string()));
        }
        if profile.integrated_auth {
            parts.push(("Trusted_Connection".into(), "Yes".into()));
        } else {
            if !profile.username.trim().is_empty() {
                parts.push(("Uid".into(), profile.username.trim().to_string()));
            }
            if !profile.plain_password.is_empty() {
                parts.push(("Pwd".into(), profile.plain_password.clone()));
            }
        }
        if profile.provider == "PostgreSQL" {
            parts.push((
                "SSLMode".into(),
                if profile.use_tls { "prefer" } else { "disable" }.into(),
            ));
            // psqlODBC otherwise reports an unconstrained VARCHAR as VARCHAR(255).
            parts.push(("MaxVarcharSize".into(), "0".into()));
            // Request text for NUMERIC without a typmod, avoiding a synthetic
            // precision of 28. Explicit NUMERIC(p,s) declarations stay numeric.
            parts.push(("NumericAs".into(), "12".into()));
        } else if profile.provider == "MySQL" {
            parts.push(("CHARSET".into(), "utf8mb4".into()));
        }
    }

    for (k, v) in parse_extra_params(&profile.extra)? {
        if let Some(existing) = parts.iter_mut().find(|(ek, _)| ek.eq_ignore_ascii_case(&k)) {
            existing.1 = v;
        } else {
            parts.push((k, v));
        }
    }

    let mut out = String::new();
    for (k, v) in parts {
        if !out.is_empty() {
            out.push(';');
        }
        out.push_str(&k);
        out.push('=');
        if k.eq_ignore_ascii_case("Driver") && v.starts_with('{') && v.ends_with('}') {
            out.push_str(&v);
        } else {
            out.push_str(&odbc_escape(&v));
        }
    }
    Ok(out)
}

#[derive(Clone, Debug)]
pub enum DbParam {
    Text(String),
    Null,
}

#[derive(Clone, Debug)]
pub struct DbQueryResult {
    pub columns: Vec<String>,
    pub specs: Vec<DbColumnSpec>,
    pub rows: Vec<Vec<String>>,
}

#[derive(Clone, Debug)]
pub struct DbError {
    pub message: String,
    pub sql_states: Vec<String>,
    pub native_code: i32,
}

impl DbError {
    pub fn simple(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            sql_states: Vec::new(),
            native_code: 0,
        }
    }

    pub fn is_missing_driver(&self) -> bool {
        let lower = self.message.to_ascii_lowercase();
        self.sql_states
            .iter()
            .any(|s| s.eq_ignore_ascii_case("IM002") || s.eq_ignore_ascii_case("IM003"))
            || lower.contains("im002")
            || lower.contains("im003")
            || lower.contains("data source name not found")
            || lower.contains("can't open lib")
            || lower.contains("specified driver could not be loaded")
            || lower.contains("driver could not be loaded")
    }

    pub fn is_missing_table(&self) -> bool {
        self.native_code == 208
            || self
                .sql_states
                .iter()
                .any(|s| s == "42P01" || s == "42S02")
    }
}

pub trait DbConn: Send {
    fn server_version(&self) -> String;
    fn list_tables(&mut self, cancel: &CancelFlag) -> Result<Vec<[String; 3]>, DbError>;
    fn query(
        &mut self,
        sql: &str,
        params: &[DbParam],
        row_limit: usize,
        cancel: &CancelFlag,
    ) -> Result<DbQueryResult, DbError>;
    fn query_with_progress(
        &mut self,
        sql: &str,
        params: &[DbParam],
        row_limit: usize,
        cancel: &CancelFlag,
        on_rows: &mut dyn FnMut(usize),
    ) -> Result<DbQueryResult, DbError> {
        let res = self.query(sql, params, row_limit, cancel)?;
        on_rows(res.rows.len());
        Ok(res)
    }
    fn execute(&mut self, sql: &str, params: &[DbParam], cancel: &CancelFlag) -> Result<usize, DbError>;
    fn execute_prepared_batches(
        &mut self,
        sql: &str,
        next_batch: &mut dyn FnMut(&mut Vec<DbParam>) -> Option<usize>,
        cancel: &CancelFlag,
        on_batch_done: &mut dyn FnMut(usize),
    ) -> Result<usize, DbError> {
        let mut params = Vec::new();
        let mut total = 0usize;
        while let Some(rows_in_batch) = next_batch(&mut params) {
            if cancel.is_canceled() {
                return Err(DbError::simple("Operation cancelled."));
            }
            self.execute(sql, &params, cancel)?;
            total += rows_in_batch;
            on_batch_done(total);
        }
        Ok(total)
    }
    fn begin_transaction(&mut self) -> Result<(), DbError>;
    fn commit(&mut self) -> Result<(), DbError>;
    fn rollback(&mut self);
}

pub type OpenOverrideFn = Box<dyn Fn(&DbProfile) -> Result<Box<dyn DbConn>, DbError> + Send + Sync>;

static OPEN_OVERRIDE: Mutex<Option<OpenOverrideFn>> = Mutex::new(None);

/// Test seam for deterministic offline unit and integration checks.
pub fn set_open_override(hook: Option<OpenOverrideFn>) {
    if let Ok(mut guard) = OPEN_OVERRIDE.lock() {
        *guard = hook;
    }
}

fn driver_candidates<'a>(provider: &str, explicit_driver: &'a str) -> Vec<&'a str> {
    let defaults: &[&str] = if provider == "PostgreSQL" {
        POSTGRES_DRIVERS
    } else if provider == "MySQL" {
        MYSQL_DRIVERS
    } else if provider == "SQL Server" {
        SQLSERVER_DRIVERS
    } else {
        &[]
    };
    let trimmed = explicit_driver.trim();
    if trimmed.is_empty() {
        return if defaults.is_empty() {
            vec![""]
        } else {
            defaults.to_vec()
        };
    }
    let mut out = vec![trimmed];
    if defaults.iter().any(|d| d.eq_ignore_ascii_case(trimmed)) {
        for &d in defaults {
            if !d.eq_ignore_ascii_case(trimmed) {
                out.push(d);
            }
        }
    }
    out
}

pub fn open_connection(profile: &DbProfile, cancel: &CancelFlag) -> FlowResult<Box<dyn DbConn>> {
    cancel.check()?;
    profile.validate()?;
    let mut resolved = profile.clone();
    if !resolved.integrated_auth && !resolved.password_env.trim().is_empty() {
        resolved.plain_password = resolved.resolve_password()?;
        resolved.validate()?;
    }
    if let Ok(guard) = OPEN_OVERRIDE.lock() {
        if let Some(ref f) = *guard {
            return f(&resolved).map_err(|e| FlowError::invalid(e.message));
        }
    }

    let candidates = driver_candidates(&resolved.provider, &resolved.driver);

    let mut driver_missing = false;
    for candidate in &candidates {
        cancel.check()?;
        let cs = build_connection_string(&resolved, if candidate.is_empty() { None } else { Some(*candidate) })?;
        match odbc_ffi::open_odbc(&cs, &resolved.provider) {
            Ok(conn) => return Ok(conn),
            Err(err) => {
                if err.is_missing_driver() && candidates.len() > 1 {
                    driver_missing = true;
                    continue;
                }
                return Err(FlowError::invalid(err.message));
            }
        }
    }
    if driver_missing {
        return Err(FlowError::invalid(format!(
            "No matching 64-bit ODBC driver was found for {}. Install a 64-bit {} ODBC driver or specify the exact Driver/DSN name.",
            resolved.provider, resolved.provider
        )));
    }
    Err(FlowError::invalid("Could not open database connection."))
}

pub fn test_connection(profile: &DbProfile, cancel: &CancelFlag) -> FlowResult<String> {
    let start = Instant::now();
    let conn = open_connection(profile, cancel)?;
    let ms = start.elapsed().as_millis();
    let version = conn.server_version();
    if version.is_empty() {
        Ok(format!("Connected to {} ({} ms).", safe_summary(profile), ms))
    } else {
        Ok(format!(
            "Connected to {} ({}, {} ms).",
            safe_summary(profile),
            version,
            ms
        ))
    }
}

fn is_unicode_mark(c: char) -> bool {
    matches!(
        c,
        '\u{0300}'..='\u{036F}' // Combining Diacritical Marks
            | '\u{0483}'..='\u{0489}' // Cyrillic combining marks
            | '\u{0591}'..='\u{05BD}'
            | '\u{05BF}'
            | '\u{05C1}'..='\u{05C2}'
            | '\u{05C4}'..='\u{05C5}'
            | '\u{05C7}' // Hebrew points/accents
            | '\u{0610}'..='\u{061A}'
            | '\u{064B}'..='\u{065F}'
            | '\u{0670}'
            | '\u{06D6}'..='\u{06DC}'
            | '\u{06DF}'..='\u{06E4}'
            | '\u{06E7}'..='\u{06E8}'
            | '\u{06EA}'..='\u{06ED}' // Arabic marks
            | '\u{0900}'..='\u{0903}'
            | '\u{093A}'..='\u{094F}'
            | '\u{0951}'..='\u{0957}'
            | '\u{0962}'..='\u{0963}' // Devanagari
            | '\u{0981}'..='\u{0983}'
            | '\u{09BC}'
            | '\u{09BE}'..='\u{09C4}'
            | '\u{09C7}'..='\u{09C8}'
            | '\u{09CB}'..='\u{09CD}'
            | '\u{09D7}'
            | '\u{09E2}'..='\u{09E3}' // Bengali
            | '\u{0A01}'..='\u{0A03}'
            | '\u{0A3C}'
            | '\u{0A3E}'..='\u{0A42}'
            | '\u{0A47}'..='\u{0A48}'
            | '\u{0A4B}'..='\u{0A4D}'
            | '\u{0A51}'
            | '\u{0A70}'..='\u{0A71}'
            | '\u{0A75}' // Gurmukhi
            | '\u{0A81}'..='\u{0A83}'
            | '\u{0ABC}'
            | '\u{0ABE}'..='\u{0AC5}'
            | '\u{0AC7}'..='\u{0AC9}'
            | '\u{0ACB}'..='\u{0ACD}'
            | '\u{0AE2}'..='\u{0AE3}' // Gujarati
            | '\u{0B01}'..='\u{0B03}'
            | '\u{0B3C}'
            | '\u{0B3E}'..='\u{0B44}'
            | '\u{0B47}'..='\u{0B48}'
            | '\u{0B4B}'..='\u{0B4D}'
            | '\u{0B55}'..='\u{0B57}'
            | '\u{0B62}'..='\u{0B63}' // Oriya
            | '\u{0B82}'
            | '\u{0BBE}'..='\u{0BC2}'
            | '\u{0BC6}'..='\u{0BC8}'
            | '\u{0BCA}'..='\u{0BCD}'
            | '\u{0BD7}' // Tamil
            | '\u{0C00}'..='\u{0C04}'
            | '\u{0C3C}'
            | '\u{0C3E}'..='\u{0C44}'
            | '\u{0C46}'..='\u{0C48}'
            | '\u{0C4A}'..='\u{0C4D}'
            | '\u{0C55}'..='\u{0C56}'
            | '\u{0C62}'..='\u{0C63}' // Telugu
            | '\u{0C81}'..='\u{0C83}'
            | '\u{0CBC}'
            | '\u{0CBE}'..='\u{0CC4}'
            | '\u{0CC6}'..='\u{0CC8}'
            | '\u{0CCA}'..='\u{0CCD}'
            | '\u{0CD5}'..='\u{0CD6}'
            | '\u{0CE2}'..='\u{0CE3}' // Kannada
            | '\u{0D00}'..='\u{0D03}'
            | '\u{0D3B}'..='\u{0D3C}'
            | '\u{0D3E}'..='\u{0D44}'
            | '\u{0D46}'..='\u{0D48}'
            | '\u{0D4A}'..='\u{0D4D}'
            | '\u{0D57}'
            | '\u{0D62}'..='\u{0D63}' // Malayalam
            | '\u{0D81}'..='\u{0D83}'
            | '\u{0DCA}'
            | '\u{0DCF}'..='\u{0DD4}'
            | '\u{0DD6}'
            | '\u{0DD8}'..='\u{0DDF}'
            | '\u{0DF2}'..='\u{0DF3}' // Sinhala
            | '\u{0E31}'
            | '\u{0E34}'..='\u{0E3A}'
            | '\u{0E47}'..='\u{0E4E}' // Thai
            | '\u{0EB1}'
            | '\u{0EB4}'..='\u{0EBC}'
            | '\u{0EC8}'..='\u{0ECE}' // Lao
            | '\u{0F18}'..='\u{0F19}'
            | '\u{0F35}'
            | '\u{0F37}'
            | '\u{0F39}'
            | '\u{0F71}'..='\u{0F84}'
            | '\u{0F86}'..='\u{0F87}'
            | '\u{0F8D}'..='\u{0FBC}' // Tibetan
            | '\u{102B}'..='\u{103E}'
            | '\u{1056}'..='\u{1059}'
            | '\u{105E}'..='\u{1060}'
            | '\u{1062}'..='\u{1064}'
            | '\u{1067}'..='\u{106D}'
            | '\u{1071}'..='\u{1074}'
            | '\u{1082}'..='\u{108D}'
            | '\u{108F}'
            | '\u{109A}'..='\u{109D}' // Myanmar
            | '\u{17B4}'..='\u{17DD}' // Khmer
            | '\u{1AB0}'..='\u{1AFF}' // Combining Diacritical Marks Extended
            | '\u{1DC0}'..='\u{1DFF}' // Combining Diacritical Marks Supplement
            | '\u{20D0}'..='\u{20FF}' // Combining Diacritical Marks for Symbols
            | '\u{FE20}'..='\u{FE2F}' // Combining Half Marks
    )
}

fn is_valid_identifier_part(part: &str) -> bool {
    let mut chars = part.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_alphabetic() || first == '_') {
        return false;
    }
    let mut count = 1usize;
    for c in chars {
        count += 1;
        if count > 128 {
            return false;
        }
        if !(c.is_alphanumeric() || matches!(c, '_' | '$' | '-') || is_unicode_mark(c)) {
            return false;
        }
    }
    true
}

pub fn validate_table_name(table_name: &str) -> FlowResult<()> {
    let trimmed = table_name.trim();
    if trimmed.is_empty() {
        return Err(FlowError::invalid(
            "Enter a target database table name (e.g. orders or public.orders).",
        ));
    }
    if trimmed.chars().count() > 260 {
        return Err(FlowError::invalid("Table name is too long."));
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.is_empty() || parts.len() > 2 {
        return Err(FlowError::invalid(
            "Use a table name like orders or schema.orders.",
        ));
    }
    for part in parts {
        if !is_valid_identifier_part(part) {
            return Err(FlowError::invalid(
                "Table name must use letters, digits, underscores, hyphens or $ (e.g. public.orders).",
            ));
        }
    }
    Ok(())
}

pub fn quote_single(provider: &str, name: &str) -> String {
    if provider == "SQL Server" {
        format!("[{}]", name.replace(']', "]]"))
    } else if provider == "MySQL" {
        format!("`{}`", name.replace('`', "``"))
    } else {
        format!("\"{}\"", name.replace('"', "\"\""))
    }
}

pub fn quote_identifier(provider: &str, identifier: &str) -> String {
    identifier
        .trim()
        .split('.')
        .map(|p| quote_single(provider, p))
        .collect::<Vec<_>>()
        .join(".")
}

fn unique_headers(raw_cols: &[String]) -> FlowResult<Vec<String>> {
    let count = raw_cols.len();
    if count == 0 || count > MAX_COLUMNS {
        return Err(FlowError::invalid(format!(
            "Query returned {} columns. PipeCraft Studio supports 1–128 columns.",
            count
        )));
    }
    let mut headers = Vec::with_capacity(count);
    let mut used = AHashSet::with_capacity(count);
    for (i, raw) in raw_cols.iter().enumerate() {
        let trimmed = raw.trim();
        let base = if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
            format!("Column{}", i + 1)
        } else if trimmed.chars().count() > 120 {
            trimmed.chars().take(120).collect()
        } else {
            trimmed.to_string()
        };
        let mut candidate = base.clone();
        let mut suffix = 2usize;
        while !used.insert(candidate.to_lowercase()) {
            candidate = format!("{}_{}", base, suffix);
            suffix += 1;
        }
        headers.push(candidate);
    }
    Ok(headers)
}

pub fn execute_connection(
    workspace: &Workspace,
    connection_name: &str,
    mode: &str,
    cancel: &CancelFlag,
) -> FlowResult<Table> {
    if connection_name.trim().is_empty() {
        return Err(FlowError::invalid(
            "Choose a saved database connection, or open DB Connections to create one.",
        ));
    }
    let profile = workspace.open_connection(connection_name)?;
    let mut conn = open_connection(&profile, cancel)?;
    if mode == "List tables" {
        let mut result = Table::new(&["Schema", "Table", "Type"])?;
        if let Ok(rows) = conn.list_tables(cancel) {
            for r in rows {
                cancel.check()?;
                result.push_row(&r)?;
            }
        }
        return Ok(result);
    }
    let mut status = Table::new(&["Connection", "Provider", "Target", "Status"])?;
    let version = conn.server_version();
    let msg = if version.is_empty() {
        "Connected".to_string()
    } else {
        format!("Connected ({})", version)
    };
    status.push_row(&[profile.name.as_str(), profile.provider.as_str(), &safe_summary(&profile), &msg])?;
    Ok(status)
}

pub fn execute_input(
    workspace: &Workspace,
    connection_name: &str,
    sql: &str,
    limit_text: &str,
    cancel: &CancelFlag,
) -> FlowResult<Table> {
    execute_input_with_progress(workspace, connection_name, sql, limit_text, cancel, &mut |_, _| {})
}

pub fn execute_input_with_progress(
    workspace: &Workspace,
    connection_name: &str,
    sql: &str,
    limit_text: &str,
    cancel: &CancelFlag,
    on_progress: &mut dyn FnMut(usize, Option<usize>),
) -> FlowResult<Table> {
    if connection_name.trim().is_empty() {
        return Err(FlowError::invalid(
            "Choose a saved database connection, or open DB Connections to create one.",
        ));
    }
    if sql.trim().is_empty() {
        return Err(FlowError::invalid("Enter a SQL SELECT query."));
    }
    if sql.contains('\0') {
        return Err(FlowError::invalid("SQL query cannot contain null characters."));
    }
    let mut limit = MAX_ROWS;
    if !limit_text.trim().is_empty() {
        let parsed: usize = limit_text.trim().parse().map_err(|_| {
            FlowError::invalid(format!(
                "Row limit must be a whole number from 0 to {}.",
                MAX_ROWS
            ))
        })?;
        if parsed > MAX_ROWS {
            return Err(FlowError::invalid(format!(
                "Row limit must be a whole number from 0 to {}.",
                MAX_ROWS
            )));
        }
        if parsed > 0 {
            limit = parsed;
        }
    }

    let profile = workspace.open_connection(connection_name)?;
    let mut conn = open_connection(&profile, cancel)?;
    let res = conn
        .query_with_progress(sql, &[], limit, cancel, &mut |n| on_progress(n, None))
        .map_err(|e| FlowError::invalid(e.message))?;
    if res.columns.is_empty() {
        return Err(FlowError::invalid(
            "The SQL query returned no columns. Use a SELECT query for DB Input, or DB Row for statements.",
        ));
    }
    let headers = unique_headers(&res.columns)?;
    let mut table = Table::with_capacity(&headers, res.rows.len(), res.rows.len() * headers.len() * 12)?;
    let specs: Vec<Option<DbColumnSpec>> = res.specs.into_iter().map(Some).collect();
    table.set_columns(specs);
    for row in &res.rows {
        cancel.check()?;
        table.push_row(row)?;
    }
    Ok(table)
}

fn read_target(
    conn: &mut dyn DbConn,
    provider: &str,
    quoted_table: &str,
    allow_missing: bool,
    cancel: &CancelFlag,
) -> FlowResult<Option<TargetColumns>> {
    cancel.check()?;
    if allow_missing && provider == "PostgreSQL" {
        let probe = conn.query(
            "SELECT CASE WHEN to_regclass(?) IS NULL THEN 1 ELSE 0 END",
            &[DbParam::Text(quoted_table.to_string())],
            1,
            cancel,
        );
        match probe {
            Ok(res) => {
                if let Some(val) = res.rows.first().and_then(|r| r.first()) {
                    if val == "1" || val.eq_ignore_ascii_case("true") {
                        return Ok(None);
                    }
                }
            }
            Err(err) => {
                return Err(FlowError::invalid(format!(
                    "Cannot read target schema for {}. {}",
                    quoted_table, err.message
                )));
            }
        }
    }

    let sql = format!("SELECT * FROM {} WHERE 1 = 0", quoted_table);
    match conn.query(&sql, &[], 0, cancel) {
        Ok(res) => {
            let mut target = TargetColumns::new(provider);
            for (name, spec) in res.columns.into_iter().zip(res.specs.into_iter()) {
                if let Err(dup) = target.insert(&name, spec) {
                    return Err(FlowError::invalid(format!(
                        "Ambiguous target column {} in {}.",
                        dup, quoted_table
                    )));
                }
            }
            Ok(Some(target))
        }
        Err(err) => {
            cancel.check()?;
            if allow_missing && err.is_missing_table() {
                return Ok(None);
            }
            Err(FlowError::invalid(format!(
                "Cannot read target schema for {}. {}",
                quoted_table, err.message
            )))
        }
    }
}

fn read_collations(
    conn: &mut dyn DbConn,
    provider: &str,
    quoted_table: &str,
    target: &TargetColumns,
    cancel: &CancelFlag,
) -> FlowResult<AHashMap<String, String>> {
    let mut result = AHashMap::new();
    let pg = provider == "PostgreSQL";
    let sql = if pg {
        "SELECT a.attname, ns.nspname, col.collname, a.atttypmod - 4 \
         FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class t ON t.oid = a.attrelid \
         JOIN pg_catalog.pg_collation col ON col.oid = a.attcollation \
         JOIN pg_catalog.pg_namespace ns ON ns.oid = col.collnamespace \
         WHERE t.oid = pg_catalog.to_regclass(?) AND t.relkind = 'r' AND NOT t.relhassubclass \
         AND a.attinhcount = 0 AND NOT a.attisdropped AND a.atttypid = 'pg_catalog.varchar'::regtype"
    } else {
        "SELECT name, is_nullable, collation_name, CASE WHEN system_type_id = 231 THEN max_length / 2 ELSE max_length END \
         FROM sys.columns WHERE object_id = OBJECT_ID(?, 'U') AND system_type_id IN (167, 231) \
         AND user_type_id = system_type_id AND is_computed = 0 AND is_sparse = 0 AND max_length > 0"
    };
    let res = conn
        .query(sql, &[DbParam::Text(quoted_table.to_string())], MAX_COLUMNS * 4, cancel)
        .map_err(|e| FlowError::invalid(e.message))?;

    for row in &res.rows {
        if row.len() < 4 {
            continue;
        }
        let name = &row[0];
        let Some(spec) = target.get(name) else {
            continue;
        };
        let Ok(reported_size) = row[3].trim().parse::<i32>() else {
            continue;
        };
        if spec.size != reported_size {
            continue;
        }
        if !pg {
            let is_null = row[1] == "1" || row[1].eq_ignore_ascii_case("true");
            if spec.nullable != Some(is_null) {
                continue;
            }
        }
        let collation = if pg {
            format!(
                "{}.{}",
                quote_single(provider, &row[1]),
                quote_single(provider, &row[2])
            )
        } else {
            let col = row[2].trim();
            if col.is_empty() || !col.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                continue;
            }
            col.to_string()
        };
        let k = if target.is_case_sensitive() {
            name.clone()
        } else {
            name.to_lowercase()
        };
        result.insert(k, collation);
    }
    Ok(result)
}

fn check_schema(
    conn: &mut dyn DbConn,
    frame: &mut Snapshot,
    history: &DbSchemaHistory,
    provider: &str,
    table_name: &str,
    allow_missing: bool,
    policy: &str,
    cancel: &CancelFlag,
) -> FlowResult<()> {
    let quoted_table = quote_identifier(provider, table_name);
    let target = read_target(conn, provider, &quoted_table, allow_missing, cancel)?;
    let mut report = compare_schema(
        provider,
        table_name,
        &frame.headers,
        &frame.columns,
        target.as_ref(),
        policy,
    )?;
    history.compare(&mut report, target.as_ref(), policy);
    if report.error().is_none() && report.columns.iter().any(|c| c.alter.is_some()) {
        if let Some(ref target_map) = target {
            let collations = read_collations(conn, provider, &quoted_table, target_map, cancel)?;
            for c in &mut report.columns {
                if let Some(ref mut alter) = c.alter {
                    let k = if target_map.is_case_sensitive() {
                        c.name.clone()
                    } else {
                        c.name.to_lowercase()
                    };
                    if let Some(coll) = collations.get(&k) {
                        *alter = format!("{} COLLATE {}{}", alter, coll, c.null_clause);
                    } else {
                        c.problem = Some("Widen manually".to_string());
                    }
                }
            }
        }
    }
    let err = report.error();
    frame.schema = Some(report);
    if let Some(msg) = err {
        return Err(FlowError::invalid(msg));
    }
    Ok(())
}

fn widen_columns(
    conn: &mut dyn DbConn,
    provider: &str,
    quoted_table: &str,
    frame: &mut Snapshot,
    history: &DbSchemaHistory,
    cancel: &CancelFlag,
) -> FlowResult<()> {
    let lock_sql = if provider == "PostgreSQL" {
        format!("LOCK TABLE {} IN ACCESS EXCLUSIVE MODE", quoted_table)
    } else {
        format!("SELECT TOP (1) 1 FROM {} WITH (TABLOCKX, HOLDLOCK)", quoted_table)
    };
    cancel.check()?;
    conn.execute(&lock_sql, &[], cancel)
        .map_err(|e| FlowError::invalid(e.message))?;
    let table_name = frame
        .schema
        .as_ref()
        .map(|s| s.table_name.clone())
        .unwrap_or_default();
    check_schema(conn, frame, history, provider, &table_name, false, "Override", cancel)?;
    let alters: Vec<(String, String)> = frame
        .schema
        .as_ref()
        .map(|s| {
            s.columns
                .iter()
                .filter_map(|c| c.alter.as_ref().map(|a| (c.name.clone(), a.clone())))
                .collect()
        })
        .unwrap_or_default();
    for (col_name, alter) in alters {
        cancel.check()?;
        let sql = format!(
            "ALTER TABLE {} ALTER COLUMN {} {}",
            quoted_table,
            quote_single(provider, &col_name),
            alter
        );
        conn.execute(&sql, &[], cancel)
            .map_err(|e| FlowError::invalid(e.message))?;
    }
    Ok(())
}

pub(crate) const PRIVATE_UPSERT_ONLY: &str =
    "Upsert by key requires a private PostgreSQL worker. Export the design to private Git.";

pub fn execute_output(
    workspace: &Workspace,
    output: &Step,
    data: &Table,
    frame: &mut Snapshot,
    commit: bool,
    cancel: &CancelFlag,
) -> FlowResult<usize> {
    execute_output_with_progress(workspace, output, data, frame, commit, cancel, &mut |_, _| {})
}

pub fn execute_output_with_progress(
    workspace: &Workspace,
    output: &Step,
    data: &Table,
    frame: &mut Snapshot,
    commit: bool,
    cancel: &CancelFlag,
    on_progress: &mut dyn FnMut(usize, Option<usize>),
) -> FlowResult<usize> {
    let v = &output.values;
    let connection_name = v.first().map(String::as_str).unwrap_or("");
    let table_name = v.get(1).map(String::as_str).unwrap_or("");
    let action = v.get(2).map(String::as_str).unwrap_or("Append rows");
    if commit && action == crate::project::UPSERT_BY_KEY {
        return Err(FlowError::invalid(PRIVATE_UPSERT_ONLY));
    }
    let batch_text = v.get(3).map(String::as_str).unwrap_or("500");
    let policy = v.get(4).map(String::as_str).unwrap_or("Show error");

    if connection_name.trim().is_empty() {
        return Err(FlowError::invalid(
            "Choose a saved database connection, or open DB Connections to create one.",
        ));
    }
    validate_table_name(table_name)?;
    let requested_batch: usize = if batch_text.trim().is_empty() {
        500
    } else {
        let batch: usize = batch_text.trim().parse().map_err(|_| {
            FlowError::invalid("Batch size must be a whole number from 1 to 10,000.")
        })?;
        if !(1..=10_000).contains(&batch) {
            return Err(FlowError::invalid(
                "Batch size must be a whole number from 1 to 10,000.",
            ));
        }
        batch
    };

    let profile = workspace.open_connection(connection_name)?;
    let history = DbSchemaHistory::load(workspace, &profile, output)?;
    let mut conn = open_connection(&profile, cancel)?;
    let provider = profile.provider.as_str();
    let quoted_table = quote_identifier(provider, table_name);
    let can_create = action == "Create table if missing";

    if !commit || can_create {
        check_schema(
            conn.as_mut(),
            frame,
            &history,
            provider,
            table_name,
            can_create,
            policy,
            cancel,
        )?;
        if !commit {
            return Ok(0);
        }
    }

    conn.begin_transaction()
        .map_err(|e| FlowError::invalid(e.message))?;

    let tx_res: FlowResult<usize> = (|| {
        let should_create = can_create && frame.schema.as_ref().map(|s| s.create).unwrap_or(false);
        if should_create {
            let defs: Vec<String> = data
                .headers()
                .iter()
                .enumerate()
                .map(|(i, name)| {
                    format!(
                        "{} {}",
                        quote_single(provider, name),
                        create_type(provider, data.column_spec(i))
                    )
                })
                .collect();
            let mut ddl = format!("CREATE TABLE {} ({})", quoted_table, defs.join(", "));
            if provider == "MySQL" {
                ddl.push_str(" DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
            }
            cancel.check()?;
            conn.execute(&ddl, &[], cancel)
                .map_err(|e| FlowError::invalid(e.message))?;
        } else {
            check_schema(
                conn.as_mut(),
                frame,
                &history,
                provider,
                table_name,
                false,
                policy,
                cancel,
            )?;
            let needs_widen = frame
                .schema
                .as_ref()
                .map(|s| s.columns.iter().any(|c| c.alter.is_some()))
                .unwrap_or(false);
            if needs_widen {
                widen_columns(conn.as_mut(), provider, &quoted_table, frame, &history, cancel)?;
            }
        }

        if action == "Truncate and insert" {
            cancel.check()?;
            let clear_sql = format!("DELETE FROM {}", quoted_table);
            conn.execute(&clear_sql, &[], cancel)
                .map_err(|e| FlowError::invalid(e.message))?;
        }

        let col_count = data.col_count();
        let col_list: Vec<String> = data
            .headers()
            .iter()
            .map(|h| quote_single(provider, h))
            .collect();
        let col_list_joined = col_list.join(", ");
        let row_placeholders = format!("({})", vec!["?"; col_count].join(", "));

        let build_batch_insert_sql = |batch_rows: usize| -> String {
            let mut sql = String::with_capacity(
                quoted_table.len()
                    + col_list_joined.len()
                    + batch_rows * (row_placeholders.len() + 2)
                    + 32,
            );
            sql.push_str("INSERT INTO ");
            sql.push_str(&quoted_table);
            sql.push_str(" (");
            sql.push_str(&col_list_joined);
            sql.push_str(") VALUES ");
            for b in 0..batch_rows {
                if b > 0 {
                    sql.push_str(", ");
                }
                sql.push_str(&row_placeholders);
            }
            sql
        };

        let blank_is_null: Vec<bool> = (0..col_count)
            .map(|i| {
                let src_scalar = data.column_spec(i).map(|s| s.is_scalar()).unwrap_or(false);
                let tgt_scalar = frame
                    .schema
                    .as_ref()
                    .and_then(|s| s.columns.get(i))
                    .map(|c| c.native_scalar)
                    .unwrap_or(false);
                src_scalar && tgt_scalar
            })
            .collect();

        let total_rows = data.row_count();
        let mut last_emit = Instant::now();
        on_progress(0, Some(total_rows));

        let mut written = 0usize;
        if total_rows > 0 && provider == "PostgreSQL" {
            // Fast & safe PostgreSQL path: 0-parameter multi-row INSERT via SQLExecDirectW.
            // Bypasses psqlODBC's ParameterDescription ('t') limits and millions of
            // SQLBindParameter calls while staying inside the same atomic transaction,
            // with standard_conforming_strings-independent escaping and a 1 MB batch cap.
            const MAX_PG_LITERAL_BATCH_BYTES: usize = 1_000_000;
            let max_rows_per_batch = requested_batch.clamp(1, 1_000);
            let prefix = format!("INSERT INTO {} ({}) VALUES ", quoted_table, col_list_joined);
            let mut sql_buf = String::with_capacity(prefix.len() + 4096);
            while written < total_rows {
                cancel.check()?;
                sql_buf.clear();
                sql_buf.push_str(&prefix);
                let mut rows_in_batch = 0usize;
                while written + rows_in_batch < total_rows && rows_in_batch < max_rows_per_batch {
                    if rows_in_batch > 0 && sql_buf.len() >= MAX_PG_LITERAL_BATCH_BYTES {
                        break;
                    }
                    if rows_in_batch > 0 {
                        sql_buf.push_str(", ");
                    }
                    sql_buf.push('(');
                    let r = written + rows_in_batch;
                    for c in 0..col_count {
                        if c > 0 {
                            sql_buf.push_str(", ");
                        }
                        let cell = data.cell(r, c);
                        let is_null = blank_is_null[c] && cell.is_empty();
                        format_pg_literal(&mut sql_buf, cell, is_null)?;
                    }
                    sql_buf.push(')');
                    rows_in_batch += 1;
                }
                conn.execute(&sql_buf, &[], cancel)
                    .map_err(|e| FlowError::invalid(e.message))?;
                written += rows_in_batch;
                if written == total_rows
                    || written == rows_in_batch
                    || last_emit.elapsed() >= std::time::Duration::from_millis(35)
                {
                    on_progress(written, Some(total_rows));
                    last_emit = Instant::now();
                }
            }
        } else if total_rows > 0 {
            let rows_per_batch = effective_insert_batch_size(provider, col_count, requested_batch)
                .min(total_rows.max(1));
            let full_batches = total_rows / rows_per_batch;
            if full_batches > 0 {
                let full_sql = build_batch_insert_sql(rows_per_batch);
                let mut cursor = 0usize;
                let full_limit = full_batches * rows_per_batch;
                let batch_written = conn
                    .execute_prepared_batches(
                        &full_sql,
                        &mut |params| {
                            if cursor >= full_limit {
                                return None;
                            }
                            params.clear();
                            params.reserve(rows_per_batch * col_count);
                            let end = cursor + rows_per_batch;
                            for r in cursor..end {
                                for c in 0..col_count {
                                    let cell = data.cell(r, c);
                                    if blank_is_null[c] && cell.is_empty() {
                                        params.push(DbParam::Null);
                                    } else {
                                        params.push(DbParam::Text(cell.to_string()));
                                    }
                                }
                            }
                            cursor = end;
                            Some(rows_per_batch)
                        },
                        cancel,
                        &mut |done| {
                            if done == total_rows
                                || done == rows_per_batch
                                || last_emit.elapsed() >= std::time::Duration::from_millis(35)
                            {
                                on_progress(done, Some(total_rows));
                                last_emit = Instant::now();
                            }
                        },
                    )
                    .map_err(|e| FlowError::invalid(e.message))?;
                written += batch_written;
            }

            let remainder = total_rows - written;
            if remainder > 0 {
                cancel.check()?;
                let rem_sql = build_batch_insert_sql(remainder);
                let mut params = Vec::with_capacity(remainder * col_count);
                for r in written..total_rows {
                    for c in 0..col_count {
                        let cell = data.cell(r, c);
                        if blank_is_null[c] && cell.is_empty() {
                            params.push(DbParam::Null);
                        } else {
                            params.push(DbParam::Text(cell.to_string()));
                        }
                    }
                }
                conn.execute(&rem_sql, &params, cancel)
                    .map_err(|e| FlowError::invalid(e.message))?;
                written += remainder;
                on_progress(written, Some(total_rows));
            }
        }

        cancel.check()?;
        conn.commit().map_err(|e| FlowError::invalid(e.message))?;
        if let Some(ref mut report) = frame.schema {
            report.applied = true;
            history.save(&frame.headers, &frame.columns, report);
        }
        Ok(written)
    })();

    if tx_res.is_err() {
        conn.rollback();
    }
    tx_res
}

/// Format a cell value as a PostgreSQL SQL literal that is safe against SQL injection
/// and behaves identically whether `standard_conforming_strings` is `on` or `off`.
pub fn format_pg_literal(out: &mut String, value: &str, is_null: bool) -> FlowResult<()> {
    if is_null {
        out.push_str("NULL");
        return Ok(());
    }
    if value.contains('\0') {
        return Err(FlowError::invalid(
            "PostgreSQL text values cannot contain NUL characters.",
        ));
    }
    if !value
        .bytes()
        .any(|b| b == b'\'' || b == b'\\' || b == b'\r' || b == b'\n')
    {
        out.push('\'');
        out.push_str(value);
        out.push('\'');
        return Ok(());
    }
    if value.bytes().any(|b| b == b'\\' || b == b'\r' || b == b'\n') {
        out.push_str("E'");
        for ch in value.chars() {
            match ch {
                '\'' => out.push_str("''"),
                '\\' => out.push_str("\\\\"),
                '\r' => out.push_str("\\r"),
                '\n' => out.push_str("\\n"),
                _ => out.push(ch),
            }
        }
        out.push('\'');
    } else {
        out.push('\'');
        for ch in value.chars() {
            if ch == '\'' {
                out.push_str("''");
            } else {
                out.push(ch);
            }
        }
        out.push('\'');
    }
    Ok(())
}

/// Safe multi-row `INSERT ... VALUES (...), (...)` batch size honoring provider and driver limits.
pub fn effective_insert_batch_size(provider: &str, col_count: usize, requested: usize) -> usize {
    let cols = col_count.max(1);
    let req = requested.clamp(1, 10_000);
    match provider {
        // SQL Server: 2,100 max bind params & 1,000 max rows per VALUES clause.
        "SQL Server" => req.min(1_000).min(2_000 / cols).max(1),
        // PostgreSQL (psqlODBC): keep ParameterDescription ('t') well under 64 KB / int16
        // and psqlODBC's prepare-parameter desync threshold (~7,500+ params in psqlODBC 13.x).
        // 2,000 params -> <= 8,006-byte 't' message while still cutting round-trips ~50-100x.
        "PostgreSQL" => req.min(1_000).min(2_000 / cols).max(1),
        // MySQL: 65,535 max bind params; cap at 4,000 params & 1,000 rows for fast, safe packets.
        "MySQL" => req.min(1_000).min(4_000 / cols).max(1),
        // Generic ODBC: single-row prepared statement reuse for universal driver compatibility.
        _ => 1,
    }
}

/// Parse `[ColumnName]` placeholders outside SQL single-quoted string literals and bind them as parameters.
pub fn prepare_parameterized_sql(
    sql: &str,
    data: &Table,
    named_params: bool,
) -> FlowResult<(String, Vec<usize>)> {
    let mut indices = Vec::new();
    let mut sb = String::with_capacity(sql.len());
    let chars: Vec<char> = sql.chars().collect();
    let mut i = 0;
    let mut in_single = false;

    while i < chars.len() {
        let ch = chars[i];
        if in_single {
            sb.push(ch);
            if ch == '\'' {
                if i + 1 < chars.len() && chars[i + 1] == '\'' {
                    sb.push('\'');
                    i += 2;
                    continue;
                } else {
                    in_single = false;
                }
            }
            i += 1;
            continue;
        }
        if ch == '\'' {
            in_single = true;
            sb.push(ch);
            i += 1;
            continue;
        }
        if ch == '[' {
            let mut name = String::new();
            let mut j = i + 1;
            let mut closed = false;
            while j < chars.len() {
                if chars[j] == ']' {
                    if j + 1 < chars.len() && chars[j + 1] == ']' {
                        name.push(']');
                        j += 2;
                        continue;
                    }
                    closed = true;
                    break;
                }
                name.push(chars[j]);
                j += 1;
            }
            if !closed {
                return Err(FlowError::invalid(
                    "Unclosed [Column] reference in SQL statement.",
                ));
            }
            let idx = data.index_of(&name)?;
            if named_params {
                sb.push_str(&format!("@p{}", indices.len()));
            } else {
                sb.push('?');
            }
            indices.push(idx);
            i = j + 1;
            continue;
        }
        sb.push(ch);
        i += 1;
    }

    Ok((sb, indices))
}

pub fn execute_row(
    workspace: &Workspace,
    connection_name: &str,
    sql: &str,
    mode: &str,
    data: &Table,
    commit: bool,
    cancel: &CancelFlag,
) -> FlowResult<Table> {
    execute_row_with_progress(
        workspace,
        connection_name,
        sql,
        mode,
        data,
        commit,
        cancel,
        &mut |_, _| {},
    )
}

pub fn execute_row_with_progress(
    workspace: &Workspace,
    connection_name: &str,
    sql: &str,
    mode: &str,
    data: &Table,
    commit: bool,
    cancel: &CancelFlag,
    on_progress: &mut dyn FnMut(usize, Option<usize>),
) -> FlowResult<Table> {
    if connection_name.trim().is_empty() {
        return Err(FlowError::invalid(
            "Choose a saved database connection, or open DB Connections to create one.",
        ));
    }
    if sql.trim().is_empty() {
        return Err(FlowError::invalid("Enter a SQL statement."));
    }
    if sql.contains('\0') {
        return Err(FlowError::invalid(
            "SQL statement cannot contain null characters.",
        ));
    }
    let profile = workspace.open_connection(connection_name)?;
    let (prepared, indices) = prepare_parameterized_sql(sql, data, false)?;
    if !commit {
        return Ok(data.clone());
    }

    let mut conn = open_connection(&profile, cancel)?;
    conn.begin_transaction()
        .map_err(|e| FlowError::invalid(e.message))?;

    let tx_res: FlowResult<()> = (|| {
        if mode == "Run once" {
            if !indices.is_empty() && data.row_count() == 0 {
                return Err(FlowError::invalid(
                    "The SQL statement references input columns, but the input has 0 rows.",
                ));
            }
            let params: Vec<DbParam> = indices
                .iter()
                .map(|&col| DbParam::Text(data.cell(0, col).to_string()))
                .collect();
            cancel.check()?;
            conn.execute(&prepared, &params, cancel)
                .map_err(|e| FlowError::invalid(e.message))?;
            on_progress(data.row_count(), Some(data.row_count()));
        } else {
            let total_rows = data.row_count();
            let mut last_emit = Instant::now();
            on_progress(0, Some(total_rows));
            let mut row_idx = 0usize;
            conn.execute_prepared_batches(
                &prepared,
                &mut |params| {
                    if row_idx >= total_rows {
                        return None;
                    }
                    params.clear();
                    for &col in &indices {
                        params.push(DbParam::Text(data.cell(row_idx, col).to_string()));
                    }
                    row_idx += 1;
                    Some(1)
                },
                cancel,
                &mut |done| {
                    if done == total_rows
                        || ((done & 7) == 0
                            && last_emit.elapsed() >= std::time::Duration::from_millis(40))
                    {
                        on_progress(done, Some(total_rows));
                        last_emit = Instant::now();
                    }
                },
            )
            .map_err(|e| FlowError::invalid(e.message))?;
        }
        cancel.check()?;
        conn.commit().map_err(|e| FlowError::invalid(e.message))?;
        Ok(())
    })();

    if let Err(e) = tx_res {
        conn.rollback();
        return Err(e);
    }
    Ok(data.clone())
}

// =========================================================================
// Windows DPAPI (100% binary compatible with PipeCraft Studio C# ProtectedData)
// =========================================================================

#[cfg(windows)]
mod dpapi {
    use crate::error::{FlowError, FlowResult};
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct CryptIntegerBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            data_in: *const CryptIntegerBlob,
            desc: *const u16,
            optional_entropy: *const CryptIntegerBlob,
            reserved: *mut c_void,
            prompt_struct: *mut c_void,
            flags: u32,
            data_out: *mut CryptIntegerBlob,
        ) -> i32;
        fn CryptUnprotectData(
            data_in: *const CryptIntegerBlob,
            desc_out: *mut *mut u16,
            optional_entropy: *const CryptIntegerBlob,
            reserved: *mut c_void,
            prompt_struct: *mut c_void,
            flags: u32,
            data_out: *mut CryptIntegerBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    pub fn protect(plain: &[u8], entropy: &[u8]) -> FlowResult<Vec<u8>> {
        let mut plain_buf = plain.to_vec();
        let mut ent_buf = entropy.to_vec();
        let in_blob = CryptIntegerBlob {
            cb_data: plain_buf.len() as u32,
            pb_data: plain_buf.as_mut_ptr(),
        };
        let ent_blob = CryptIntegerBlob {
            cb_data: ent_buf.len() as u32,
            pb_data: ent_buf.as_mut_ptr(),
        };
        let mut out_blob = CryptIntegerBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                &ent_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err(FlowError::io("Could not encrypt database password."));
        }
        let result =
            unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) }
                .to_vec();
        unsafe {
            LocalFree(out_blob.pb_data as *mut c_void);
        }
        Ok(result)
    }

    pub fn unprotect(cipher: &[u8], entropy: &[u8]) -> FlowResult<Vec<u8>> {
        let mut cipher_buf = cipher.to_vec();
        let mut ent_buf = entropy.to_vec();
        let in_blob = CryptIntegerBlob {
            cb_data: cipher_buf.len() as u32,
            pb_data: cipher_buf.as_mut_ptr(),
        };
        let ent_blob = CryptIntegerBlob {
            cb_data: ent_buf.len() as u32,
            pb_data: ent_buf.as_mut_ptr(),
        };
        let mut out_blob = CryptIntegerBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                &ent_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err(FlowError::io("Could not decrypt database password."));
        }
        let result =
            unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) }
                .to_vec();
        unsafe {
            LocalFree(out_blob.pb_data as *mut c_void);
        }
        Ok(result)
    }
}

#[cfg(not(windows))]
mod dpapi {
    // Non-Windows hosts do not have Windows DPAPI. Keep a base64 pass-through so existing
    // `DbProfile::serialize`/`deserialize` round-trip tests continue to work without a keyring.
    // On Linux workers, prefer `password_env` (alias `passwordEnv`) so secrets stay out of JSON,
    // and use `DbProfile::from_file` so stored `protectedPassword` files are rejected unless
    // file permissions have no group/other bits (`mode & 0o077 == 0`).
    use crate::error::FlowResult;
    pub fn protect(plain: &[u8], _entropy: &[u8]) -> FlowResult<Vec<u8>> {
        Ok(plain.to_vec())
    }
    pub fn unprotect(cipher: &[u8], _entropy: &[u8]) -> FlowResult<Vec<u8>> {
        Ok(cipher.to_vec())
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode(input: &str) -> Result<Vec<u8>, ()> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if bytes.len() % 4 != 0 {
        return Err(());
    }
    let val = |b: u8| -> Result<u32, ()> {
        match b {
            b'A'..=b'Z' => Ok((b - b'A') as u32),
            b'a'..=b'z' => Ok((b - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((b - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(()),
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.chunks_exact(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if pad2 && !pad3 {
            return Err(());
        }
        let c = if pad2 { 0 } else { val(chunk[2])? };
        let d = if pad3 { 0 } else { val(chunk[3])? };
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xFF) as u8);
        if !pad2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if !pad3 {
            out.push((n & 0xFF) as u8);
        }
    }
    Ok(out)
}

#[allow(dead_code)]
fn _keep_schema_imports(_: &DbSchemaReport, _: &str) {
    let _ = column_type("PostgreSQL");
}

/// Encrypt a local session secret with Windows DPAPI.
/// Returns `None` when empty, when DPAPI fails, or on non-Windows platforms
/// (so plaintext tokens are never written to disk outside DPAPI).
pub fn protect_local_secret(plain: &str, entropy: &[u8]) -> Option<String> {
    if plain.is_empty() {
        return None;
    }
    #[cfg(windows)]
    {
        dpapi::protect(plain.as_bytes(), entropy)
            .ok()
            .map(|cipher| base64_encode(&cipher))
    }
    #[cfg(not(windows))]
    {
        let _ = entropy;
        None
    }
}

/// Decrypt a local session secret previously encrypted by `protect_local_secret`.
pub fn unprotect_local_secret(protected_b64: &str, entropy: &[u8]) -> Option<String> {
    if protected_b64.trim().is_empty() {
        return None;
    }
    #[cfg(windows)]
    {
        let cipher = base64_decode(protected_b64.trim()).ok()?;
        let bytes = dpapi::unprotect(&cipher, entropy).ok()?;
        String::from_utf8(bytes).ok()
    }
    #[cfg(not(windows))]
    {
        let _ = entropy;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_secret_helper_protects_on_windows_only() {
        let entropy = b"PipeCraft.UnitTest.v1";
        let secret = "pcu_0123456789abcdef0123456789abcdef";
        #[cfg(windows)]
        {
            let cipher = protect_local_secret(secret, entropy).expect("DPAPI encrypt");
            assert_ne!(cipher, secret);
            assert_eq!(unprotect_local_secret(&cipher, entropy).as_deref(), Some(secret));
            assert_eq!(protect_local_secret("", entropy), None);
            assert_eq!(unprotect_local_secret("not-valid", entropy), None);
        }
        #[cfg(not(windows))]
        {
            assert_eq!(protect_local_secret(secret, entropy), None);
            assert_eq!(unprotect_local_secret("anything", entropy), None);
        }
    }

    #[test]
    fn password_env_serde_and_never_persists_secret() {
        let json_camel = r#"{"name":"pg","provider":"PostgreSQL","host":"db","database":"app","passwordEnv":"PIPECRAFT_TEST_PW_1"}"#;
        let p_camel = DbProfile::deserialize(json_camel.as_bytes()).unwrap();
        assert_eq!(p_camel.password_env, "PIPECRAFT_TEST_PW_1");
        assert!(p_camel.plain_password.is_empty());

        let json_snake = r#"{"name":"pg","provider":"PostgreSQL","host":"db","database":"app","password_env":"PIPECRAFT_TEST_PW_2"}"#;
        let p_snake = DbProfile::deserialize(json_snake.as_bytes()).unwrap();
        assert_eq!(p_snake.password_env, "PIPECRAFT_TEST_PW_2");

        let mut with_resolved = p_snake.clone();
        with_resolved.plain_password = "should-not-be-written".into();
        with_resolved.protected_password = "stale-blob".into();
        let saved = String::from_utf8(with_resolved.serialize().unwrap()).unwrap();
        assert!(saved.contains("password_env"));
        assert!(!saved.contains("should-not-be-written"));
        assert!(!saved.contains("protectedPassword"));
        assert!(!saved.contains("stale-blob"));

        // Legacy profile without password_env omits the field on serialize.
        let legacy = DbProfile {
            name: "legacy".into(),
            provider: "PostgreSQL".into(),
            host: "db".into(),
            ..Default::default()
        };
        let legacy_json = String::from_utf8(legacy.serialize().unwrap()).unwrap();
        assert!(!legacy_json.contains("password_env"));
        assert!(!legacy_json.contains("passwordEnv"));
    }

    #[test]
    fn password_env_validation_and_resolution() {
        let bad = DbProfile {
            name: "bad".into(),
            provider: "PostgreSQL".into(),
            host: "db".into(),
            password_env: "BAD=NAME;x".into(),
            ..Default::default()
        };
        assert!(bad.validate().is_err());

        let var_name = "PIPECRAFT_CORE_DB_PW_TEST_VAR_98231";
        std::env::set_var(var_name, "env-secret-pw");
        let p = DbProfile {
            name: "envdb".into(),
            provider: "PostgreSQL".into(),
            host: "db".into(),
            username: "etl".into(),
            password_env: var_name.into(),
            ..Default::default()
        };
        let seen_pw = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let seen_clone = seen_pw.clone();
        set_open_override(Some(Box::new(move |prof| {
            *seen_clone.lock().unwrap() = prof.plain_password.clone();
            Err(DbError::simple("stop"))
        })));
        let _ = open_connection(&p, &CancelFlag::new());
        set_open_override(None);
        std::env::remove_var(var_name);

        assert_eq!(*seen_pw.lock().unwrap(), "env-secret-pw");
        assert!(p.plain_password.is_empty());

        let missing = DbProfile {
            name: "missing".into(),
            provider: "PostgreSQL".into(),
            host: "db".into(),
            password_env: "PIPECRAFT_CORE_DEFINITELY_UNSET_99999".into(),
            ..Default::default()
        };
        let err = open_connection(&missing, &CancelFlag::new()).err().unwrap();
        assert!(err.to_string().contains("PIPECRAFT_CORE_DEFINITELY_UNSET_99999"));
    }

    #[test]
    fn is_missing_driver_detects_windows_and_unixodbc_errors() {
        let unixodbc = DbError {
            message: "[unixODBC][Driver Manager]Can't open lib 'PostgreSQL Unicode(x64)' : file not found".into(),
            sql_states: vec!["01000".into()],
            native_code: 0,
        };
        assert!(unixodbc.is_missing_driver());
        for (state, msg) in [
            ("IM002", "Data source name not found and no default driver specified"),
            ("IM003", "Specified driver could not be loaded"),
            ("01000", "Driver could not be loaded"),
        ] {
            assert!(DbError {
                message: msg.into(),
                sql_states: vec![state.into()],
                native_code: 0,
            }
            .is_missing_driver());
        }
        for (state, msg) in [
            ("28P01", "password authentication failed for user"),
            ("08001", "could not connect to server"),
            ("42P01", "relation does not exist"),
        ] {
            assert!(!DbError {
                message: msg.into(),
                sql_states: vec![state.into()],
                native_code: 0,
            }
            .is_missing_driver());
        }
    }

    #[test]
    fn driver_candidates_handles_cross_platform_fallback_and_custom_drivers() {
        let defaults = driver_candidates("PostgreSQL", "");
        assert_eq!(defaults.len(), 2);
        assert!(defaults.contains(&"PostgreSQL Unicode"));
        assert!(defaults.contains(&"PostgreSQL Unicode(x64)"));
        assert!(!defaults.iter().any(|d| d.contains("ANSI")));

        assert_eq!(
            driver_candidates("PostgreSQL", "PostgreSQL Unicode(x64)"),
            vec!["PostgreSQL Unicode(x64)", "PostgreSQL Unicode"]
        );
        assert_eq!(
            driver_candidates("PostgreSQL", "PostgreSQL Unicode"),
            vec!["PostgreSQL Unicode", "PostgreSQL Unicode(x64)"]
        );
        assert_eq!(
            driver_candidates("PostgreSQL", "CustomPgDriver"),
            vec!["CustomPgDriver"]
        );
        assert_eq!(
            driver_candidates("ODBC", "DSN=Prod"),
            vec!["DSN=Prod"]
        );
    }
}
