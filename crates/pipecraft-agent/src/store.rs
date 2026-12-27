use anyhow::{ensure, Context, Result};
use pipecraft_core::workspace::{
    atomic_write, check_name, open_empty, read_limited, require_local,
};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};

pub const RUNTIME: &str = "csv-v1";
pub const RUNTIME_DB: &str = "db-v1";
pub const MAX_OUTPUT: usize = 64 * 1024 * 1024;
const FOLDERS: [&str; 9] = [
    "trust",
    "registry",
    "input",
    "connections",
    "snapshots",
    "work",
    "sealed",
    "journal",
    "output",
];

pub fn id(value: &str) -> Result<()> {
    ensure!(
        (1..=64).contains(&value.len())
            && value.as_bytes()[0].is_ascii_alphanumeric()
            && value
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_'))
            && check_name(value).is_ok(),
        "invalid identifier"
    );
    Ok(())
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            write!(out, "{b:02x}").unwrap();
            out
        })
}

pub fn unhex<const N: usize>(s: &str) -> Result<[u8; N]> {
    ensure!(
        s.len() == N * 2
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "invalid hexadecimal value"
    );
    let mut out = [0; N];
    for (i, x) in out.iter_mut().enumerate() {
        *x = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)?;
    }
    Ok(out)
}

pub fn sha(bytes: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, bytes).as_ref())
}

pub fn nonce() -> Result<String> {
    let mut buf = [0; 16];
    SystemRandom::new()
        .fill(&mut buf)
        .ok()
        .context("OS random source unavailable")?;
    Ok(hex(&buf))
}

pub fn absolute(path: &Path) -> Result<PathBuf> {
    let path = std::path::absolute(path)?;
    require_local(&path)?;
    Ok(path)
}

pub fn write(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    atomic_write(path, replace, |file| {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })?;
    Ok(())
}

pub fn save(path: &Path, value: &impl Serialize, replace: bool) -> Result<()> {
    write(path, &serde_json::to_vec_pretty(value)?, replace)
}

pub fn load<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = read_limited(path, 64 * 1024)?;
    serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes))
        .context("invalid JSON file")
}

pub fn mkdir(path: &Path) -> Result<()> {
    require_local(path)?;
    if !path.try_exists()? {
        let mut dir = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
        dir.recursive(true).create(path)?;
        #[cfg(unix)]
        File::open(path.parent().context("missing parent")?)?.sync_all()?;
    }
    require_local(path)?;
    ensure!(path.is_dir(), "expected a directory");
    Ok(())
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, clap::Args)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    #[arg(long, default_value = "demo")]
    pub tenant: String,
    #[arg(long, default_value = "qa")]
    pub environment: String,
    #[arg(long, default_value = "default")]
    pub pool: String,
    #[arg(long, default_value = "v1")]
    pub binding: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub agent: String,
    pub scope: Scope,
    pub endpoint: Option<String>,
    pub dev_loopback: bool,
    pub poll_seconds: u64,
    pub timeout_seconds: u64,
    pub memory_mb: u64,
    pub revoked_digests: Vec<String>,
    #[serde(default)]
    pub allow_db: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_registry: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_registry_url: Option<String>,
}

impl Config {
    pub fn new(agent: String, scope: Scope, endpoint: Option<String>, dev_loopback: bool) -> Self {
        Self {
            agent,
            scope,
            endpoint,
            dev_loopback,
            poll_seconds: 3,
            timeout_seconds: 300,
            memory_mb: 512,
            revoked_digests: vec![],
            allow_db: false,
            private_registry: None,
            private_registry_url: None,
        }
    }

    pub fn uses_private_registry(&self) -> bool {
        self.private_registry.is_some() || self.private_registry_url.is_some()
    }

    pub fn runtimes(&self) -> Vec<&'static str> {
        if self.uses_private_registry() && self.allow_db {
            vec![RUNTIME_DB]
        } else if self.allow_db {
            vec![RUNTIME, RUNTIME_DB]
        } else {
            vec![RUNTIME]
        }
    }

    fn validate(&self) -> Result<()> {
        for value in [
            &self.agent,
            &self.scope.tenant,
            &self.scope.environment,
            &self.scope.pool,
            &self.scope.binding,
        ] {
            id(value)?;
        }
        for digest in &self.revoked_digests {
            unhex::<32>(digest)?;
        }
        ensure!(
            (1..=300).contains(&self.poll_seconds)
                && (1..=86400).contains(&self.timeout_seconds)
                && (64..=16384).contains(&self.memory_mb),
            "limits outside supported range"
        );
        ensure!(
            self.private_registry.is_none() || self.private_registry_url.is_none(),
            "use either a private registry mount or URL, not both"
        );
        if let Some(reg_url) = &self.private_registry_url {
            crate::control::validate_origin(reg_url, self.dev_loopback)?;
        }
        if let Some(url) = &self.endpoint {
            let origin = crate::control::validate_origin(url, self.dev_loopback)?;
            if self.uses_private_registry() && !self.dev_loopback {
                ensure!(
                    origin.port_or_known_default() == Some(443),
                    "private deployment requires mTLS on port 443"
                );
                if let Some(url) = &self.private_registry_url {
                    ensure!(
                        origin != crate::control::validate_origin(url, false)?,
                        "the private registry and control plane require separate origins"
                    );
                }
            }
            if let Some(root) = &self.private_registry {
                ensure!(!self.dev_loopback, "registry mounts require mTLS");
                require_local(root)?;
            }
        } else {
            ensure!(
                !self.dev_loopback && self.private_registry.is_none(),
                "development mode and registry mounts require an endpoint"
            );
        }
        Ok(())
    }
}

pub struct Store {
    pub root: PathBuf,
    pub cfg: Config,
    pub volume: String,
}

pub fn key_fingerprint(key: &[u8; 32]) -> String {
    sha(key)
}

pub fn parse_trust_keys(bytes: &[u8]) -> Result<Vec<[u8; 32]>> {
    ensure!(
        (32..=128).contains(&bytes.len()) && bytes.len() % 32 == 0,
        "invalid trust keyring size"
    );
    let mut keys = Vec::with_capacity(bytes.len() / 32);
    for chunk in bytes.chunks_exact(32) {
        let key: [u8; 32] = chunk.try_into().expect("32-byte chunk");
        ensure!(
            key.iter().any(|&b| b != 0),
            "all-zero trust key is not allowed"
        );
        ensure!(!keys.contains(&key), "duplicate trust key is not allowed");
        keys.push(key);
    }
    Ok(keys)
}

pub fn check_disjoint_keys(release: &[[u8; 32]], approval: &[[u8; 32]]) -> Result<()> {
    ensure!(
        !release.iter().any(|k| approval.contains(k)),
        "use separate release and approval keys"
    );
    Ok(())
}

impl Store {
    pub fn init(path: &Path, cfg: Config) -> Result<Self> {
        cfg.validate()?;
        let root = absolute(path)?;
        mkdir(&root)?;
        ensure!(
            fs::read_dir(&root)?.next().is_none(),
            "init requires a new or empty state directory"
        );
        Self::check_root(&root)?;
        for dir in FOLDERS {
            mkdir(&root.join(dir))?;
        }
        let volume = nonce()?;
        write(&root.join("volume.id"), volume.as_bytes(), false)?;
        save(&root.join("agent.json"), &cfg, false)?;
        Ok(Self { root, cfg, volume })
    }

    fn check_root(root: &Path) -> Result<()> {
        require_local(root)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            ensure!(
                fs::metadata(root)?.mode() & 0o077 == 0,
                "make the state directory private (chmod 700)"
            );
        }
        Ok(())
    }

    pub fn open(path: &Path) -> Result<Self> {
        let path = absolute(path)?;
        ensure!(
            path.file_name().is_some_and(|s| s == "agent.json"),
            "use the initialized agent.json"
        );
        let root = path.parent().context("missing state directory")?.to_owned();
        Self::check_root(&root)?;
        let cfg: Config = load(&path)?;
        cfg.validate()?;
        let volume = String::from_utf8(read_limited(&root.join("volume.id"), 32)?)?;
        unhex::<16>(&volume)?;
        for dir in FOLDERS {
            let child = root.join(dir);
            if dir == "connections" && !child.try_exists()? {
                mkdir(&child)?;
            }
            require_local(&child)?;
            ensure!(child.is_dir(), "incomplete state directory");
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                ensure!(
                    fs::metadata(&child)?.dev() == fs::metadata(&root)?.dev(),
                    "state spans filesystems"
                );
            }
        }
        Ok(Self { root, cfg, volume })
    }

    pub fn lock(&self) -> Result<File> {
        let f = open_empty(&self.root.join(".agent.lock")).context("cannot acquire agent lock")?;
        f.try_lock().context("agent already running")?;
        Ok(f)
    }

    /// Re-read local revocation and assignment before launch and before
    /// obtaining a permit, even when the service has been running for days.
    pub fn refresh(&self) -> Result<Self> {
        let current = Self::open(&self.root.join("agent.json"))?;
        ensure!(
            current.volume == self.volume
                && current.cfg.agent == self.cfg.agent
                && current.cfg.scope == self.cfg.scope
                && current.cfg.endpoint == self.cfg.endpoint
                && current.cfg.dev_loopback == self.cfg.dev_loopback
                && current.cfg.private_registry == self.cfg.private_registry
                && current.cfg.private_registry_url == self.cfg.private_registry_url
                && current.cfg.allow_db == self.cfg.allow_db,
            "agent assignment changed, restart after reconciliation"
        );
        Ok(current)
    }

    pub fn trust(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
        Ok(read_limited(&self.root.join("trust").join(name), limit)?)
    }

    pub fn trust_keys(&self, name: &str) -> Result<Vec<[u8; 32]>> {
        parse_trust_keys(&self.trust(name, 128)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn portable_identifiers() {
        for invalid in [
            "", "../job", "1.2", "a/b", "a:b", "Test", "-run", "nul", "com0", "con", "lpt9", "ç",
        ] {
            assert!(id(invalid).is_err());
        }
        assert!(id(&"a".repeat(65)).is_err());
        id("a-b_c0").unwrap();
        assert!(unhex::<32>(&"A0".repeat(32)).is_err());
        assert_eq!(unhex::<2>("02fe").unwrap(), [2, 254]);
    }

    #[test]
    fn old_config_defaults_allow_db_to_false() {
        let legacy = serde_json::json!({
            "agent": "node1",
            "scope": {
                "tenant": "demo",
                "environment": "qa",
                "pool": "default",
                "binding": "v1"
            },
            "endpoint": null,
            "dev_loopback": false,
            "poll_seconds": 3,
            "timeout_seconds": 300,
            "memory_mb": 512,
            "revoked_digests": []
        });
        let cfg: Config = serde_json::from_value(legacy).unwrap();
        assert!(!cfg.allow_db);
        assert_eq!(cfg.runtimes(), vec![RUNTIME]);
        let mut db_cfg = cfg;
        db_cfg.allow_db = true;
        assert_eq!(db_cfg.runtimes(), vec![RUNTIME, RUNTIME_DB]);
    }
}
