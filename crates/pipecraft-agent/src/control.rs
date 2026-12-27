//! Only fixed routes and operational identifiers cross the control boundary.
use crate::store::*;
use anyhow::{bail, ensure, Context, Result};
use pipecraft_core::workspace::MAX_PROJECT_BYTES;
use reqwest::{
    blocking::{Client, RequestBuilder},
    redirect, Certificate, Identity, Url,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    io::Read,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub run_id: String,
    pub digest: String,
    pub binding: String,
    pub attempt: u32,
    pub lease_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
}

impl Claim {
    pub fn validate(&self) -> Result<()> {
        id(&self.run_id)?;
        id(&self.binding)?;
        unhex::<32>(&self.digest)?;
        if let Some(rt) = &self.runtime {
            ensure!(
                matches!(rt.as_str(), RUNTIME | RUNTIME_DB),
                "invalid runtime"
            );
        }
        ensure!(
            (1..=100).contains(&self.attempt) && (15..=86400).contains(&self.lease_seconds),
            "invalid attempt or lease"
        );
        Ok(())
    }
}

#[derive(Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Queued,
    Running,
    Committing,
    Done,
    Cancelled,
    Failed,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    state: Status,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lookup {
    state: Status,
    attempt: u32,
}

pub fn validate_origin(s: &str, dev: bool) -> Result<Url> {
    let u = Url::parse(s).ok().context("invalid endpoint")?;
    ensure!(
        u.has_host()
            && u.username().is_empty()
            && u.password().is_none()
            && u.path() == "/"
            && u.query().is_none()
            && u.fragment().is_none()
            && !s.contains(['@', '\\'])
            && !s.chars().any(char::is_whitespace),
        "expected the control server origin only"
    );
    if dev {
        ensure!(
            u.scheme() == "http" && matches!(u.host_str(), Some("127.0.0.1" | "[::1]")),
            "development HTTP is limited to a loopback IP"
        );
    } else {
        ensure!(u.scheme() == "https", "HTTPS with mutual TLS required");
    }
    Ok(u)
}

pub struct Control {
    client: Client,
    origin: Url,
    agent: String,
    token: Option<String>,
    private_registry: bool,
    metrics: crate::metrics::Sampler,
    metrics_supported: AtomicBool,
}

pub(crate) fn tls_builder(store: &Store, identity: &str) -> Result<reqwest::blocking::ClientBuilder> {
    let roots = Certificate::from_pem_bundle(&store.trust("ca.pem", 65536)?)?;
    ensure!(!roots.is_empty(), "empty CA bundle");
    let client = Identity::from_pem(&store.trust(identity, 65536)?)?;
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(5))
        .tls_built_in_root_certs(false)
        .http1_only()
        .https_only(true)
        .identity(client);
    for ca in roots {
        builder = builder.add_root_certificate(ca);
    }
    Ok(builder)
}

/// CI never registers as a worker. Its only request accepts a closed metadata type.
pub struct Catalog {
    client: Client,
    url: Url,
}

impl Catalog {
    pub fn connect(store: &Store) -> Result<Self> {
        let origin = validate_origin(
            store
                .cfg
                .endpoint
                .as_deref()
                .context("missing CI endpoint")?,
            false,
        )?;
        ensure!(
            origin.port_or_known_default() == Some(443),
            "CI requires mTLS on port 443"
        );
        Ok(Self {
            client: tls_builder(store, "ci.pem")?.build()?,
            url: origin.join("/releases")?,
        })
    }

    pub fn register(&self, entry: &crate::release::Reference<'_>) -> Result<()> {
        let reply = self
            .client
            .post(self.url.clone())
            .json(entry)
            .send()
            .map_err(|_| anyhow::anyhow!("catalog connection failed"))?;
        ensure!(
            reply.status().as_u16() == 200,
            "catalog refused registration (HTTP {})",
            reply.status().as_u16()
        );
        let mut data = Vec::new();
        reply.take(1025).read_to_end(&mut data)?;
        ensure!(
            data.len() <= 1024
                && serde_json::from_slice::<Value>(&data).ok() == Some(json!({"registered":true})),
            "invalid catalog response"
        );
        Ok(())
    }
}

/// Client for the standalone role-separated Private Registry service.
/// Uses mutual TLS (or explicit loopback bearer token in dev mode) with zero
/// redirects, proxies, or fallback to the control plane.
pub struct RegistryClient {
    client: Client,
    origin: Url,
    principal: String,
    token: Option<String>,
}

#[derive(Debug)]
pub struct RegistryUnavailable;

impl std::fmt::Display for RegistryUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("private registry unavailable")
    }
}

impl std::error::Error for RegistryUnavailable {}

// CI and approval commands accept a URL argument as well as the provisioned
// configuration. Reject misdirected package transfers before opening a socket.
fn registry_origin(cfg: &Config, url: &str) -> Result<Url> {
    let origin = validate_origin(url, cfg.dev_loopback)?;
    if let Some(control) = &cfg.endpoint {
        ensure!(
            origin != validate_origin(control, cfg.dev_loopback)?,
            "the private registry and control plane require separate origins"
        );
    }
    if let Some(expected) = &cfg.private_registry_url {
        ensure!(
            origin == validate_origin(expected, cfg.dev_loopback)?,
            "registry URL differs from provisioned registry"
        );
    }
    Ok(origin)
}

impl RegistryClient {
    pub fn connect(store: &Store, origin_url: &str, identity: &str) -> Result<Self> {
        let origin = registry_origin(&store.cfg, origin_url)?;
        let builder;
        let mut token = None;
        if store.cfg.dev_loopback {
            let raw = String::from_utf8(store.trust("token", 261)?)?;
            let raw = raw
                .strip_prefix('\u{feff}')
                .unwrap_or(&raw)
                .trim_end_matches(['\r', '\n']);
            ensure!(
                (16..=256).contains(&raw.len()) && raw.bytes().all(|c| c.is_ascii_graphic()),
                "invalid development token"
            );
            token = Some(raw.to_owned());
            builder = Client::builder()
                .no_proxy()
                .redirect(redirect::Policy::none())
                .connect_timeout(Duration::from_secs(3))
                .timeout(Duration::from_secs(10))
                .http1_only();
        } else {
            builder = tls_builder(store, identity)?.timeout(Duration::from_secs(15));
        }
        Ok(Self {
            client: builder.build()?,
            origin,
            principal: store.cfg.agent.clone(),
            token,
        })
    }

    fn auth(&self, mut req: RequestBuilder) -> RequestBuilder {
        req = req.header("X-PipeCraft-Principal", &self.principal);
        if let Some(token) = &self.token {
            req = req.bearer_auth(token);
        }
        req
    }

    pub fn publish_bundle(&self, digest: &str, project: &[u8], release_bytes: &[u8]) -> Result<()> {
        unhex::<32>(digest)?;
        let project_str = std::str::from_utf8(project).context("project must be valid UTF-8")?;
        let release_str =
            std::str::from_utf8(release_bytes).context("release manifest must be valid UTF-8")?;
        let mut payload = serde_json::Map::new();
        payload.insert("project".into(), json!(project_str));
        payload.insert("release".into(), json!(release_str));
        let url = self.origin.join(&format!("/releases/{digest}"))?;
        let resp = self
            .auth(self.client.post(url).json(&Value::Object(payload)))
            .send()
            .map_err(|_| anyhow::anyhow!("private registry connection failed"))?;
        ensure!(
            resp.status().as_u16() == 200,
            "private registry refused publish (HTTP {})",
            resp.status().as_u16()
        );
        let mut data = Vec::new();
        resp.take(4097).read_to_end(&mut data)?;
        ensure!(data.len() <= 4096, "oversized registry response");
        let reply: Value =
            serde_json::from_slice(&data).context("invalid registry publish reply")?;
        ensure!(
            reply.get("published") == Some(&json!(true))
                && reply.get("digest") == Some(&json!(digest)),
            "unexpected registry publish reply"
        );
        Ok(())
    }

    pub fn put_approval(&self, digest: &str, approval_bytes: &[u8]) -> Result<()> {
        unhex::<32>(digest)?;
        ensure!(approval_bytes.len() <= 64 * 1024, "approval too large");
        let url = self
            .origin
            .join(&format!("/releases/{digest}/approval.json"))?;
        let resp = self
            .auth(
                self.client
                    .put(url)
                    .header("Content-Type", "application/json")
                    .body(approval_bytes.to_vec()),
            )
            .send()
            .map_err(|_| anyhow::anyhow!("private registry connection failed"))?;
        ensure!(
            resp.status().as_u16() == 200,
            "private registry refused approval (HTTP {})",
            resp.status().as_u16()
        );
        let mut data = Vec::new();
        resp.take(4097).read_to_end(&mut data)?;
        ensure!(data.len() <= 4096, "oversized registry response");
        let reply: Value =
            serde_json::from_slice(&data).context("invalid registry approval reply")?;
        ensure!(
            reply.get("approved") == Some(&json!(true))
                && reply.get("digest") == Some(&json!(digest)),
            "unexpected registry approval reply"
        );
        Ok(())
    }

    pub fn fetch_file(&self, digest: &str, filename: &str) -> Result<Vec<u8>> {
        unhex::<32>(digest)?;
        let limit = match filename {
            "project.flow.json" => MAX_PROJECT_BYTES,
            "release.json" | "approval.json" => 64 * 1024,
            "connections.json" => 256 * 1024,
            _ => bail!("invalid artifact filename"),
        };
        let url = self
            .origin
            .join(&format!("/releases/{digest}/{filename}"))?;
        let resp = self
            .auth(self.client.get(url))
            .send()
            .map_err(|_| RegistryUnavailable)?;
        if resp.status().is_server_error() || matches!(resp.status().as_u16(), 408 | 429) {
            return Err(RegistryUnavailable.into());
        }
        ensure!(
            resp.status().as_u16() == 200,
            "private registry refused fetch (HTTP {})",
            resp.status().as_u16()
        );
        let expected_sha = resp
            .headers()
            .get("X-PipeCraft-Digest")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let mut data = Vec::new();
        resp.take((limit + 1) as u64)
            .read_to_end(&mut data)
            .map_err(|_| RegistryUnavailable)?;
        ensure!(data.len() <= limit, "oversized registry reply");
        if let Some(expected) = expected_sha {
            ensure!(sha(&data) == expected, "registry digest header mismatch");
        }
        Ok(data)
    }
}

impl Control {
    pub fn connect(store: &Store) -> Result<Self> {
        let cfg = &store.cfg;
        let origin = validate_origin(
            cfg.endpoint
                .as_deref()
                .context("configure a control endpoint")?,
            cfg.dev_loopback,
        )?;
        let builder;
        let mut token = None;
        if cfg.dev_loopback {
            let raw = String::from_utf8(store.trust("token", 261)?)?;
            let raw = raw
                .strip_prefix('\u{feff}')
                .unwrap_or(&raw)
                .trim_end_matches(['\r', '\n']);
            ensure!(
                (16..=256).contains(&raw.len()) && raw.bytes().all(|c| c.is_ascii_graphic()),
                "invalid development token"
            );
            token = Some(raw.to_owned());
            builder = Client::builder()
                .no_proxy()
                .redirect(redirect::Policy::none())
                .connect_timeout(Duration::from_secs(3))
                .timeout(Duration::from_secs(4))
                .http1_only();
        } else {
            builder = tls_builder(store, "client.pem")?;
        }
        let api = Self {
            client: builder.build()?,
            origin,
            agent: cfg.agent.clone(),
            token,
            private_registry: cfg.uses_private_registry(),
            metrics: crate::metrics::Sampler::new(),
            metrics_supported: AtomicBool::new(true),
        };
        let scope = &cfg.scope;
        let base_body = json!({
            "tenant": scope.tenant, "environment": scope.environment,
            "pool": scope.pool, "binding": scope.binding, "volume": store.volume,
            "os": std::env::consts::OS, "arch": std::env::consts::ARCH,
            "runtime": cfg.runtimes()[0],
            "runtimes": cfg.runtimes()
        });
        if let Some(m) = api.sample_metrics() {
            let mut with_metrics = base_body.clone();
            with_metrics
                .as_object_mut()
                .unwrap()
                .insert("metrics".into(), m);
            match api.post::<serde_json::Map<String, Value>>("/agents/register", with_metrics) {
                Ok(_) => return Ok(api),
                Err(err) if err.to_string().contains("(HTTP 400)") => {
                    api.metrics_supported.store(false, Ordering::Relaxed);
                }
                Err(err) => return Err(err),
            }
        }
        api.post::<serde_json::Map<String, Value>>("/agents/register", base_body)?;
        Ok(api)
    }

    fn sample_metrics(&self) -> Option<Value> {
        if !self.metrics_supported.load(Ordering::Relaxed) {
            return None;
        }
        let sample = self.metrics.sample();
        if sample.is_empty() {
            return None;
        }
        serde_json::to_value(sample).ok()
    }

    fn send<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
        allow_idle: bool,
    ) -> Result<Option<T>> {
        let mut request = request.header("X-PipeCraft-Agent", &self.agent);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        let response = request
            .send()
            .map_err(|_| anyhow::anyhow!("control connection failed"))?;
        match response.status().as_u16() {
            204 if allow_idle => return Ok(None),
            200 => (),
            status => bail!("control request refused (HTTP {status})"),
        }
        let mut data = Vec::new();
        response
            .take(4097)
            .read_to_end(&mut data)
            .context("control read failed")?;
        ensure!(data.len() <= 4096, "oversized control reply");
        Ok(Some(
            serde_json::from_slice(&data)
                .ok()
                .context("invalid control reply")?,
        ))
    }

    fn post<T: DeserializeOwned>(&self, path: &str, body: Value) -> Result<T> {
        self.send(self.client.post(self.origin.join(path)?).json(&body), false)?
            .context("empty control reply")
    }

    pub fn fetch_artifact(&self, digest: &str, filename: &str) -> Result<Vec<u8>> {
        unhex::<32>(digest)?;
        let limit = match filename {
            "project.flow.json" => MAX_PROJECT_BYTES,
            "release.json" | "approval.json" => 64 * 1024,
            "connections.json" => 256 * 1024,
            _ => bail!("invalid artifact filename"),
        };
        let url = self
            .origin
            .join(&format!("/artifacts/{digest}/{filename}"))?;
        let mut request = self
            .client
            .get(url)
            .header("X-PipeCraft-Agent", &self.agent);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        let response = request
            .send()
            .map_err(|_| anyhow::anyhow!("control connection failed"))?;
        match response.status().as_u16() {
            200 => (),
            status => bail!("artifact request refused (HTTP {status})"),
        }
        let mut data = Vec::new();
        response
            .take((limit + 1) as u64)
            .read_to_end(&mut data)
            .context("artifact read failed")?;
        ensure!(data.len() <= limit, "oversized artifact reply");
        Ok(data)
    }

    pub fn claim(&self) -> Result<Option<Claim>> {
        let job: Option<Claim> = if let Some(m) = self.sample_metrics() {
            let request = self
                .client
                .post(self.origin.join("/runs/claim")?)
                .json(&json!({ "metrics": m }));
            match self.send(request, true) {
                Ok(val) => val,
                Err(err) if err.to_string().contains("(HTTP 400)") => {
                    self.metrics_supported.store(false, Ordering::Relaxed);
                    let fallback = self
                        .client
                        .post(self.origin.join("/runs/claim")?)
                        .json(&json!({}));
                    self.send(fallback, true)?
                }
                Err(err) => return Err(err),
            }
        } else {
            let request = self
                .client
                .post(self.origin.join("/runs/claim")?)
                .json(&json!({}));
            self.send(request, true)?
        };
        if let Some(c) = &job {
            c.validate()?;
        }
        Ok(job)
    }

    pub fn status(&self, job: &Claim) -> Result<Status> {
        let path = self.origin.join(&format!("/runs/{}", job.run_id))?;
        let data: Lookup = self
            .send(self.client.get(path), false)?
            .context("empty lookup")?;
        ensure!(
            job.attempt == data.attempt,
            "journal and ledger attempts differ"
        );
        Ok(data.state)
    }

    fn transition(&self, job: &Claim, action: &str, body: Value, expected: Status) -> Result<()> {
        let response: Reply = self.post(&format!("/runs/{}/{action}", job.run_id), body)?;
        ensure!(response.state == expected, "unexpected control state");
        Ok(())
    }

    pub fn renew(&self, job: &Claim) -> Result<()> {
        if let Some(m) = self.sample_metrics() {
            match self.transition(
                job,
                "renew",
                json!({"attempt":job.attempt,"metrics":m}),
                Status::Running,
            ) {
                Ok(()) => return Ok(()),
                Err(err) if err.to_string().contains("(HTTP 400)") => {
                    self.metrics_supported.store(false, Ordering::Relaxed);
                }
                Err(err) => return Err(err),
            }
        }
        self.transition(
            job,
            "renew",
            json!({"attempt":job.attempt}),
            Status::Running,
        )
    }
    pub fn permit(&self, job: &Claim) -> Result<()> {
        self.transition(
            job,
            "permit",
            json!({"attempt":job.attempt}),
            Status::Committing,
        )
    }
    pub fn finish(&self, job: &Claim, failure: Option<(&'static str, Option<&str>)>) -> Result<()> {
        if let Some((code, message)) = failure {
            // A sanitizer cannot reliably identify arbitrary row values and paths.
            let clean = message
                .filter(|_| !self.private_registry)
                .and_then(sanitize_error_message);
            if let Some(msg) = clean {
                match self.transition(
                    job,
                    "finish",
                    json!({"attempt":job.attempt,"state":"failed","code":code,"message":msg}),
                    Status::Failed,
                ) {
                    Ok(()) => return Ok(()),
                    Err(err) if err.to_string().contains("(HTTP 400)") => (),
                    Err(err) => return Err(err),
                }
            }
            self.transition(
                job,
                "finish",
                json!({"attempt":job.attempt,"state":"failed","code":code}),
                Status::Failed,
            )
        } else {
            self.transition(
                job,
                "finish",
                json!({"attempt":job.attempt,"state":"done"}),
                Status::Done,
            )
        }
    }
}

fn is_word_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn redact_credentials(input: &str) -> String {
    const KV_KEYS: &[&str] = &["password", "pwd", "secret", "token"];
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let word_boundary = i == 0 || !is_word_char(bytes[i - 1]);
        if word_boundary {
            let mut matched_kv = None;
            for key in KV_KEYS {
                if bytes[i..].len() >= key.len()
                    && bytes[i..i + key.len()].eq_ignore_ascii_case(key.as_bytes())
                {
                    let mut j = i + key.len();
                    while j < bytes.len() && bytes[j] == b' ' {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'=' {
                        j += 1;
                        while j < bytes.len() && bytes[j] == b' ' {
                            j += 1;
                        }
                        matched_kv = Some(j);
                        break;
                    }
                }
            }
            if let Some(val_start) = matched_kv {
                if val_start < bytes.len() && !matches!(bytes[val_start], b';' | b'\n' | b' ') {
                    out.push_str(&input[i..val_start]);
                    out.push_str("[REDACTED]");
                    if bytes[val_start] == b'{' {
                        let mut k = val_start + 1;
                        let mut closed = false;
                        while k < bytes.len() && bytes[k] != b'\n' {
                            if bytes[k] == b'}' {
                                if k + 1 < bytes.len() && bytes[k + 1] == b'}' {
                                    k += 2;
                                    continue;
                                }
                                k += 1;
                                closed = true;
                                break;
                            }
                            k += 1;
                        }
                        if !closed {
                            k = val_start + 1;
                            while k < bytes.len() && !matches!(bytes[k], b';' | b'\n') {
                                k += 1;
                            }
                        }
                        i = k;
                    } else {
                        let mut k = val_start;
                        while k < bytes.len() && !matches!(bytes[k], b';' | b' ' | b'\n') {
                            k += 1;
                        }
                        i = k;
                    }
                    continue;
                }
            }

            if bytes[i..].len() > 6
                && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer")
                && bytes[i + 6] == b' '
            {
                let mut j = i + 6;
                while j < bytes.len() && bytes[j] == b' ' {
                    j += 1;
                }
                if j < bytes.len() && !matches!(bytes[j], b'\n' | b' ') {
                    out.push_str(&input[i..j]);
                    out.push_str("[REDACTED]");
                    let mut k = j;
                    while k < bytes.len() && !matches!(bytes[k], b' ' | b'\n') {
                        k += 1;
                    }
                    i = k;
                    continue;
                }
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub fn sanitize_error_message(raw: &str) -> Option<String> {
    let mut normalized = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                normalized.push('\n');
            }
            '\n' => normalized.push('\n'),
            '\t' => normalized.push(' '),
            c if c.is_control() => (),
            c => normalized.push(c),
        }
    }
    let redacted = redact_credentials(&normalized);
    let trimmed = redacted.trim();
    if trimmed.is_empty() {
        return None;
    }
    const MAX_BYTES: usize = 1000;
    if trimmed.len() <= MAX_BYTES {
        return Some(trimmed.to_owned());
    }
    let mut end = MAX_BYTES - 3;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = trimmed[..end].trim_end();
    Some(format!("{prefix}..."))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transport_policies_are_explicit() {
        for bad in [
            "http://example.org",
            "http://localhost",
            "http://127.0.0.1@site",
            "http://[::2]",
            "https://127.0.0.1",
        ] {
            assert!(validate_origin(bad, true).is_err());
        }
        for bad in [
            "http://127.0.0.1",
            "https://example.org/run",
            "https://example.org?token=a",
            "https://me@host",
        ] {
            assert!(validate_origin(bad, false).is_err());
        }
        validate_origin("http://127.0.0.1:9090", true).unwrap();
        validate_origin("https://control.example", false).unwrap();
    }

    #[test]
    fn private_transfers_cannot_override_the_provisioned_origin() {
        let mut cfg = Config::new(
            "ci".into(),
            Scope {
                tenant: "demo".into(),
                environment: "qa".into(),
                pool: "default".into(),
                binding: "v1".into(),
            },
            Some("https://control".into()),
            false,
        );
        assert!(registry_origin(&cfg, "https://CONTROL:443/").is_err());
        cfg.private_registry_url = Some("https://registry:9444".into());
        assert!(registry_origin(&cfg, "https://other:9444").is_err());
        assert!(registry_origin(&cfg, "https://registry:9444/").is_ok());
    }

    #[test]
    fn sanitize_error_message_preserves_unicode_and_redacts_secrets() {
        let msg =
            "[unixODBC][Driver Manager]Can't open lib 'PostgreSQL Unicode(x64)' : file not found";
        assert_eq!(sanitize_error_message(msg).as_deref(), Some(msg));
        assert_eq!(
            sanitize_error_message("failed for 日本語 table").as_deref(),
            Some("failed for 日本語 table")
        );
        assert_eq!(
            sanitize_error_message(
                "connect failed: Pwd=hunter2; Password={a;b}}c}; token=abc123 secret = xyz Authorization: Bearer tok.123-abc"
            )
            .as_deref(),
            Some(
                "connect failed: Pwd=[REDACTED]; Password=[REDACTED]; token=[REDACTED] secret = [REDACTED] Authorization: Bearer [REDACTED]"
            )
        );
        assert_eq!(
            sanitize_error_message("line1\r\n\tline2\x00\x07\rline3").as_deref(),
            Some("line1\n line2\nline3")
        );
        assert_eq!(sanitize_error_message("   \r\n\t\x00  "), None);
        let long_ascii = "x".repeat(1200);
        let truncated = sanitize_error_message(&long_ascii).unwrap();
        assert!(truncated.len() <= 1000 && truncated.ends_with("..."));
        let long_utf8 = "é".repeat(600);
        let truncated_utf8 = sanitize_error_message(&long_utf8).unwrap();
        assert!(truncated_utf8.len() <= 1000 && truncated_utf8.ends_with("..."));
    }
}
