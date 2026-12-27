//! A digest selects the exact Studio bytes. Separate, domain-separated signatures
//! authorize those bytes for the runtime and then for one deployment scope.
use crate::{policy, store::*};
use anyhow::{ensure, Context, Result};
use pipecraft_core::workspace::{read_limited, MAX_PROJECT_BYTES};
use ring::{
    rand::SystemRandom,
    signature::{self, Ed25519KeyPair, KeyPair},
};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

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

fn message<T: Serialize>(domain: &str, record: &T) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&("PipeCraft/v1", domain, record))?)
}

fn sign<T: Serialize>(domain: &str, record: T, key: &Ed25519KeyPair) -> Result<Signed<T>> {
    let signature = hex(key.sign(&message(domain, &record)?).as_ref());
    Ok(Signed { record, signature })
}

fn verify<T: Serialize>(domain: &str, signed: &Signed<T>, keys: &[[u8; 32]]) -> Result<()> {
    let sig = unhex::<64>(&signed.signature)?;
    let msg = message(domain, &signed.record)?;
    ensure!(
        keys.iter().any(|public| {
            signature::UnparsedPublicKey::new(&signature::ED25519, public)
                .verify(&msg, &sig)
                .is_ok()
        }),
        "signature verification failed"
    );
    Ok(())
}

pub fn generate() -> Result<(Vec<u8>, Ed25519KeyPair)> {
    let bytes = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .ok()
        .context("cannot generate key")?;
    let key = Ed25519KeyPair::from_pkcs8(bytes.as_ref())
        .ok()
        .context("cannot parse key")?;
    Ok((bytes.as_ref().to_vec(), key))
}

pub fn keygen(private: &Path, public: &Path) -> Result<()> {
    let (bytes, key) = generate()?;
    let private = absolute(private)?;
    let public = absolute(public)?;
    ensure!(
        private != public && !public.try_exists()?,
        "use new key paths"
    );
    write(&private, &bytes, false)?;
    write(&public, key.public_key().as_ref(), false)
}

pub fn key(path: &Path) -> Result<Ed25519KeyPair> {
    let path = absolute(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            std::fs::metadata(&path)?.mode() & 0o077 == 0,
            "private key permissions too broad"
        );
    }
    Ed25519KeyPair::from_pkcs8(&read_limited(&path, 512)?)
        .ok()
        .context("invalid signing key")
}

fn registry(state: &Store, digest: &str) -> Result<PathBuf> {
    unhex::<32>(digest)?;
    ensure!(
        !state.cfg.revoked_digests.iter().any(|d| d == digest),
        "release revoked"
    );
    Ok(state.root.join("registry").join(digest))
}

fn release_keys(state: &Store) -> Result<Vec<[u8; 32]>> {
    let keys = state.trust_keys("release.pub")?;
    if state.root.join("trust/approval.pub").try_exists()? {
        let approval = state.trust_keys("approval.pub")?;
        check_disjoint_keys(&keys, &approval)?;
    }
    Ok(keys)
}

pub fn pack(state: &Store, project: &[u8], key: &Ed25519KeyPair) -> Result<String> {
    let plan = policy::validate(project).map_err(anyhow::Error::msg)?;
    let trusted = release_keys(state)?;
    ensure!(
        trusted.iter().any(|k| k.as_slice() == key.public_key().as_ref()),
        "untrusted release key"
    );
    let digest = sha(project);
    let dir = registry(state, &digest)?;
    mkdir(&dir)?;
    let record = Manifest {
        runtime: plan.runtime,
        digest: digest.clone(),
        inputs: plan.inputs,
        db_bindings: plan.db_bindings,
        connections_sha256: None,
        output: plan.output,
    };
    let signed = sign("release", record, key)?;
    persist_release(&dir, project, &signed)?;
    load_release(state, &digest)?;
    Ok(digest)
}

fn persist_release(dir: &Path, project: &[u8], signed: &Signed<Manifest>) -> Result<()> {
    for (name, bytes) in [
        ("project.flow.json", project),
        (
            "release.json",
            serde_json::to_vec_pretty(signed)?.as_slice(),
        ),
    ] {
        let path = dir.join(name);
        if path.try_exists()? {
            ensure!(
                read_limited(&path, MAX_PROJECT_BYTES)? == bytes,
                "immutable release conflict"
            );
        } else {
            write(&path, bytes, false)?;
        }
    }
    Ok(())
}

pub struct Release {
    pub project: Vec<u8>,
    pub plan: policy::Plan,
    pub has_connections: bool,
}

fn load_release(state: &Store, digest: &str) -> Result<Release> {
    let dir = registry(state, digest)?;
    Ok(read_release(state, digest, &dir)?.0)
}

fn read_release(state: &Store, digest: &str, dir: &Path) -> Result<(Release, Signed<Manifest>)> {
    let signed: Signed<Manifest> = load(&dir.join("release.json"))?;
    verify("release", &signed, &release_keys(state)?)?;
    let record = &signed.record;
    ensure!(
        !state.cfg.uses_private_registry() || record.connections_sha256.is_none(),
        "private releases require local bindings"
    );
    ensure!(
        matches!(record.runtime.as_str(), RUNTIME | RUNTIME_DB) && record.digest == digest,
        "wrong release or runtime"
    );
    let project = read_limited(&dir.join("project.flow.json"), MAX_PROJECT_BYTES)?;
    ensure!(sha(&project) == digest, "project digest mismatch");
    let plan = if record.connections_sha256.is_some() {
        policy::validate_bundled(&project).map_err(anyhow::Error::msg)?
    } else {
        policy::validate(&project).map_err(anyhow::Error::msg)?
    };
    ensure!(
        plan.runtime == record.runtime
            && plan.inputs == record.inputs
            && plan.db_bindings == record.db_bindings
            && plan.output == record.output,
        "manifest mismatch"
    );
    let has_connections = if let Some(expected_sha) = &record.connections_sha256 {
        unhex::<32>(expected_sha)?;
        let conn_bytes = read_limited(&dir.join("connections.json"), 256 * 1024)?;
        ensure!(
            sha(&conn_bytes) == *expected_sha,
            "connections digest mismatch"
        );
        true
    } else {
        false
    };
    Ok((
        Release {
            project,
            plan,
            has_connections,
        },
        signed,
    ))
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn approval_keys(state: &Store) -> Result<Vec<[u8; 32]>> {
    let approval = state.trust_keys("approval.pub")?;
    let release = state.trust_keys("release.pub")?;
    check_disjoint_keys(&release, &approval)?;
    Ok(approval)
}

const MAX_TTL: u64 = 366 * 86400;

pub fn approve(state: &Store, digest: &str, key: &Ed25519KeyPair, ttl: u64) -> Result<()> {
    ensure!(
        (1..=MAX_TTL).contains(&ttl),
        "approval lifetime must be between 1 second and 366 days"
    );
    load_release(state, digest)?;
    ensure!(
        approval_keys(state)?
            .iter()
            .any(|k| k.as_slice() == key.public_key().as_ref()),
        "untrusted approval key"
    );
    let issued = now()?;
    let record = Approval {
        digest: digest.into(),
        scope: state.cfg.scope.clone(),
        issued,
        expires: issued + ttl,
    };
    save(
        &registry(state, digest)?.join("approval.json"),
        &sign("deployment", record, key)?,
        true,
    )
}

pub fn check(state: &Store, digest: &str, binding: &str) -> Result<Release> {
    let release = load_release(state, digest)?;
    let dir = registry(state, digest)?;
    read_approval(state, digest, binding, &dir)?;
    Ok(release)
}

fn read_approval(
    state: &Store,
    digest: &str,
    binding: &str,
    dir: &Path,
) -> Result<Signed<Approval>> {
    let signed: Signed<Approval> = load(&dir.join("approval.json"))?;
    verify("deployment", &signed, &approval_keys(state)?)?;
    let record = &signed.record;
    ensure!(
        record.digest == digest
            && record.scope == state.cfg.scope
            && record.scope.binding == binding,
        "approval scope or binding mismatch"
    );
    let time = now()?;
    ensure!(
        record.issued <= time && time < record.expires && record.expires - record.issued <= MAX_TTL,
        "approval expired or not yet valid"
    );
    Ok(signed)
}

/// Copy only verified, in-memory records. The source must not supply a public
/// key, a runner, input data, an executable path, or a worker configuration.
pub fn install(state: &Store, digest: &str, source: &Path) -> Result<()> {
    let dir = registry(state, digest)?;
    let source = absolute(source)?;
    let (release, signed) = read_release(state, digest, &source)?;
    let approval = read_approval(state, digest, &state.cfg.scope.binding, &source)?;
    mkdir(&dir)?;
    persist_release(&dir, &release.project, &signed)?;
    if release.has_connections {
        let conn_bytes = read_limited(&source.join("connections.json"), 256 * 1024)?;
        let target = dir.join("connections.json");
        if target.try_exists()? {
            ensure!(
                read_limited(&target, 256 * 1024)? == conn_bytes,
                "immutable release conflict"
            );
        } else {
            write(&target, &conn_bytes, false)?;
        }
    }
    // Activation is the last atomic write. No new job can launch mid-copy.
    save(&dir.join("approval.json"), &approval, true)
}

/// Returns true if the signed release manifest declares bundled `connections.json`.
pub fn manifest_has_connections(bytes: &[u8]) -> bool {
    serde_json::from_slice::<Signed<Manifest>>(bytes)
        .ok()
        .and_then(|s| s.record.connections_sha256)
        .is_some()
}

/// The approver gets only the CI-signed pair, not CI's key or worker state.
pub fn import_signed(state: &Store, digest: &str, source: &Path) -> Result<()> {
    let dir = registry(state, digest)?;
    let (release, signed) = read_release(state, digest, &absolute(source)?)?;
    ensure!(
        !release.has_connections,
        "approve a design with local bindings only"
    );
    mkdir(&dir)?;
    persist_release(&dir, &release.project, &signed)
}

#[derive(Serialize)]
pub struct Reference<'a> {
    #[serde(flatten)]
    scope: &'a Scope,
    release_id: &'a str,
    digest: &'a str,
    runtime: String,
    issued: u64,
    expires: u64,
}

pub struct BundleBytes {
    pub project: Vec<u8>,
    pub release: Vec<u8>,
    pub runtime: String,
}

/// Validate a CI-signed release bundle in memory before uploading it to the
/// Private Registry service. Does not require approval.json yet.
pub fn read_bundle_for_publish(state: &Store, digest: &str, source: &Path) -> Result<BundleBytes> {
    registry(state, digest)?;
    let source = absolute(source)?;
    let (release, signed) = read_release(state, digest, &source)?;
    let release_bytes = serde_json::to_vec_pretty(&signed)?;
    ensure!(
        !release.has_connections,
        "private releases require local bindings"
    );
    Ok(BundleBytes {
        project: release.project,
        release: release_bytes,
        runtime: release.plan.runtime,
    })
}

/// Read and verify the signed approval.json bytes from the approver's state.
pub fn read_approval_bytes(state: &Store, digest: &str) -> Result<Vec<u8>> {
    let dir = registry(state, digest)?;
    let approval = read_approval(state, digest, &state.cfg.scope.binding, &dir)?;
    Ok(serde_json::to_vec_pretty(&approval)?)
}

/// A separately authenticated approver returns just the signed policy to CI.
pub fn reference<'a>(
    state: &'a Store,
    digest: &'a str,
    source: &Path,
    approval_dir: &Path,
    release_id: &'a str,
) -> Result<Reference<'a>> {
    id(release_id)?;
    registry(state, digest)?;
    let (release, _) = read_release(state, digest, &absolute(source)?)?;
    ensure!(
        !release.has_connections,
        "private releases require local bindings"
    );
    let approval = read_approval(
        state,
        digest,
        &state.cfg.scope.binding,
        &absolute(approval_dir)?,
    )?;
    Ok(Reference {
        scope: &state.cfg.scope,
        release_id,
        digest,
        runtime: release.plan.runtime,
        issued: approval.record.issued,
        expires: approval.record.expires,
    })
}

/// Write into a dedicated private registry root per deployment scope and
/// binding. A retry after a lost registration reply reuses the same bytes.
pub fn publish<'a>(
    state: &'a Store,
    digest: &'a str,
    source: &Path,
    root: &Path,
    release_id: &'a str,
) -> Result<Reference<'a>> {
    id(release_id)?;
    registry(state, digest)?;
    let source = absolute(source)?;
    let (release, signed) = read_release(state, digest, &source)?;
    let approval = read_approval(state, digest, &state.cfg.scope.binding, &source)?;
    ensure!(
        !release.has_connections,
        "private releases require local bindings"
    );
    let dir = absolute(root)?.join(digest);
    mkdir(&dir)?;
    persist_release(&dir, &release.project, &signed)?;
    let path = dir.join("approval.json");
    if path.try_exists()? {
        let previous: Signed<Approval> = load(&path)?;
        verify("deployment", &previous, &approval_keys(state)?)?;
        ensure!(
            previous.record.scope == state.cfg.scope && previous.record.digest == digest,
            "use a separate registry per deployment scope and binding"
        );
        ensure!(
            previous.signature == approval.signature
                || previous.record.issued < approval.record.issued,
            "stale or conflicting approval"
        );
    }
    save(&path, &approval, true)?;
    Ok(Reference {
        scope: &state.cfg.scope,
        release_id,
        digest,
        runtime: release.plan.runtime,
        issued: approval.record.issued,
        expires: approval.record.expires,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum TrustRole {
    Release,
    Approval,
}

impl TrustRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::Approval => "approval",
        }
    }

    fn file_name(self) -> &'static str {
        match self {
            Self::Release => "release.pub",
            Self::Approval => "approval.pub",
        }
    }

    fn other(self) -> Self {
        match self {
            Self::Release => Self::Approval,
            Self::Approval => Self::Release,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum TrustAction {
    List,
    Add,
    Remove,
}

pub fn manage_trust_keys(
    state: &Store,
    role: TrustRole,
    action: TrustAction,
    public: Option<&Path>,
) -> Result<serde_json::Value> {
    let role_file = role.file_name();
    let role_path = state.root.join("trust").join(role_file);
    let other_file = role.other().file_name();
    let other_path = state.root.join("trust").join(other_file);

    let read_single_pub = |path: &Path| -> Result<[u8; 32]> {
        let bytes = read_limited(&absolute(path)?, 32)?;
        let parsed = parse_trust_keys(&bytes)?;
        ensure!(parsed.len() == 1, "expected one raw 32-byte public key");
        Ok(parsed[0])
    };

    match action {
        TrustAction::List => {
            ensure!(public.is_none(), "--public is not used with --action list");
            let keys = state.trust_keys(role_file)?;
            let fingerprints: Vec<String> = keys.iter().map(key_fingerprint).collect();
            Ok(serde_json::json!({
                "role": role.as_str(),
                "count": keys.len(),
                "fingerprints": fingerprints,
            }))
        }
        TrustAction::Add => {
            let new_key = read_single_pub(public.context("--public is required for add")?)?;
            let mut keys = if role_path.try_exists()? {
                state.trust_keys(role_file)?
            } else {
                Vec::new()
            };
            ensure!(keys.len() < 4, "trust keyring cannot exceed 4 keys");
            ensure!(!keys.contains(&new_key), "duplicate trust key is not allowed");
            if other_path.try_exists()? {
                let other_keys = state.trust_keys(other_file)?;
                ensure!(
                    !other_keys.contains(&new_key),
                    "use separate release and approval keys"
                );
            }
            let added = key_fingerprint(&new_key);
            keys.push(new_key);
            let mut raw = Vec::with_capacity(keys.len() * 32);
            for k in &keys {
                raw.extend_from_slice(k);
            }
            write(&role_path, &raw, true)?;
            let fingerprints: Vec<String> = keys.iter().map(key_fingerprint).collect();
            Ok(serde_json::json!({
                "role": role.as_str(),
                "action": "add",
                "count": keys.len(),
                "added": added,
                "fingerprints": fingerprints,
            }))
        }
        TrustAction::Remove => {
            let target_key = read_single_pub(public.context("--public is required for remove")?)?;
            let mut keys = state.trust_keys(role_file)?;
            let pos = keys
                .iter()
                .position(|k| k == &target_key)
                .context("trust key not found in keyring")?;
            ensure!(keys.len() > 1, "cannot remove the last trust key");
            let removed = key_fingerprint(&target_key);
            keys.remove(pos);
            let mut raw = Vec::with_capacity(keys.len() * 32);
            for k in &keys {
                raw.extend_from_slice(k);
            }
            write(&role_path, &raw, true)?;
            let fingerprints: Vec<String> = keys.iter().map(key_fingerprint).collect();
            Ok(serde_json::json!({
                "role": role.as_str(),
                "action": "remove",
                "count": keys.len(),
                "removed": removed,
                "fingerprints": fingerprints,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_downtime_key_rotation_for_release_and_approval_keys() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("pc-rot-{}", nonce()?));
        let scope = Scope {
            tenant: "test".into(),
            environment: "qa".into(),
            pool: "default".into(),
            binding: "v1".into(),
        };
        let store = Store::init(&dir, Config::new("node1".into(), scope, None, false))?;
        let (_, rel_old) = generate()?;
        let (_, rel_new) = generate()?;
        let (_, app_old) = generate()?;
        let (_, app_new) = generate()?;
        let (_, extra1) = generate()?;
        let (_, extra2) = generate()?;
        let (_, extra3) = generate()?;

        let write_pub = |name: &str, key: &Ed25519KeyPair| -> Result<PathBuf> {
            let p = dir.join(name);
            write(&p, key.public_key().as_ref(), true)?;
            Ok(p)
        };
        let rel_old_pub = write_pub("rel_old.pub", &rel_old)?;
        let rel_new_pub = write_pub("rel_new.pub", &rel_new)?;
        let app_old_pub = write_pub("app_old.pub", &app_old)?;
        let app_new_pub = write_pub("app_new.pub", &app_new)?;
        let extra1_pub = write_pub("extra1.pub", &extra1)?;
        let extra2_pub = write_pub("extra2.pub", &extra2)?;
        let extra3_pub = write_pub("extra3.pub", &extra3)?;
        let zero_pub = dir.join("zero.pub");
        write(&zero_pub, &[0u8; 32], true)?;

        // Bootstrap with old release and approval keys.
        write(&dir.join("trust/release.pub"), rel_old.public_key().as_ref(), false)?;
        write(&dir.join("trust/approval.pub"), app_old.public_key().as_ref(), false)?;

        // Cannot remove the last key, add duplicate, add zero key, or overlap roles.
        assert!(manage_trust_keys(&store, TrustRole::Release, TrustAction::Remove, Some(&rel_old_pub)).is_err());
        assert!(manage_trust_keys(&store, TrustRole::Release, TrustAction::Add, Some(&rel_old_pub)).is_err());
        assert!(manage_trust_keys(&store, TrustRole::Release, TrustAction::Add, Some(&zero_pub)).is_err());
        assert!(manage_trust_keys(&store, TrustRole::Release, TrustAction::Add, Some(&app_old_pub)).is_err());
        assert!(manage_trust_keys(&store, TrustRole::Approval, TrustAction::Add, Some(&rel_old_pub)).is_err());

        let orders = include_bytes!("../fixtures/orders/project.flow.json");
        let mut orders_v2_json: serde_json::Value = serde_json::from_slice(orders)?;
        orders_v2_json["name"] = serde_json::json!("Orders v2");
        let orders_v2 = serde_json::to_vec(&orders_v2_json)?;
        let digest_old = pack(&store, orders, &rel_old)?;
        approve(&store, &digest_old, &app_old, 3600)?;
        assert!(check(&store, &digest_old, "v1").is_ok());

        // Overlap window: add new release and approval keys alongside old keys.
        let added_rel = manage_trust_keys(&store, TrustRole::Release, TrustAction::Add, Some(&rel_new_pub))?;
        assert_eq!(added_rel["count"], 2);
        let added_app = manage_trust_keys(&store, TrustRole::Approval, TrustAction::Add, Some(&app_new_pub))?;
        assert_eq!(added_app["count"], 2);
        assert_eq!(manage_trust_keys(&store, TrustRole::Release, TrustAction::List, None)?["count"], 2);

        // Both old and new release/approval signatures are accepted during overlap.
        assert!(check(&store, &digest_old, "v1").is_ok());
        let digest_new = pack(&store, &orders_v2, &rel_new)?;
        approve(&store, &digest_new, &app_new, 3600)?;
        assert!(check(&store, &digest_new, "v1").is_ok());
        approve(&store, &digest_old, &app_new, 3600)?;
        assert!(check(&store, &digest_old, "v1").is_ok());

        // Enforce 4-key ceiling.
        assert!(manage_trust_keys(&store, TrustRole::Release, TrustAction::Add, Some(&extra1_pub)).is_ok());
        assert!(manage_trust_keys(&store, TrustRole::Release, TrustAction::Add, Some(&extra2_pub)).is_ok());
        assert!(manage_trust_keys(&store, TrustRole::Release, TrustAction::Add, Some(&extra3_pub)).is_err());
        assert!(manage_trust_keys(&store, TrustRole::Release, TrustAction::Remove, Some(&extra1_pub)).is_ok());
        assert!(manage_trust_keys(&store, TrustRole::Release, TrustAction::Remove, Some(&extra2_pub)).is_ok());

        // Drop old approval key: old approval rejected, new approval accepted.
        approve(&store, &digest_old, &app_old, 3600)?;
        assert!(manage_trust_keys(&store, TrustRole::Approval, TrustAction::Remove, Some(&app_old_pub)).is_ok());
        assert!(check(&store, &digest_old, "v1").is_err());
        assert!(approve(&store, &digest_old, &app_old, 3600).is_err());
        approve(&store, &digest_old, &app_new, 3600)?;
        assert!(check(&store, &digest_old, "v1").is_ok());

        // Drop old release key: old release signature rejected, new release accepted.
        assert!(manage_trust_keys(&store, TrustRole::Release, TrustAction::Remove, Some(&rel_old_pub)).is_ok());
        assert!(check(&store, &digest_old, "v1").is_err());
        let _ = std::fs::remove_dir_all(&dir.join("registry").join(&digest_old));
        assert!(pack(&store, orders, &rel_old).is_err());
        assert!(check(&store, &digest_new, "v1").is_ok());

        // Cross-role overlap in raw keyring files is rejected.
        let mut poisoned = Vec::with_capacity(64);
        poisoned.extend_from_slice(rel_new.public_key().as_ref());
        poisoned.extend_from_slice(app_new.public_key().as_ref());
        write(&dir.join("trust/approval.pub"), &poisoned, true)?;
        assert!(check(&store, &digest_new, "v1").is_err());
        assert!(approve(&store, &digest_new, &app_new, 3600).is_err());

        // Duplicate key in raw keyring file is rejected.
        let mut dup = Vec::with_capacity(64);
        dup.extend_from_slice(rel_new.public_key().as_ref());
        dup.extend_from_slice(rel_new.public_key().as_ref());
        write(&dir.join("trust/release.pub"), &dup, true)?;
        assert!(store.trust_keys("release.pub").is_err());

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn csv_omits_db_bindings_and_db_manifest_roundtrips_sorted() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("pc-rel-{}", nonce()?));
        let scope = Scope {
            tenant: "test".into(),
            environment: "qa".into(),
            pool: "default".into(),
            binding: "v1".into(),
        };
        let store = Store::init(&dir, Config::new("node1".into(), scope, None, false))?;
        let (_, author) = generate()?;
        let (_, approver) = generate()?;
        write(
            &dir.join("trust/release.pub"),
            author.public_key().as_ref(),
            false,
        )?;
        write(
            &dir.join("trust/approval.pub"),
            approver.public_key().as_ref(),
            false,
        )?;

        let csv_digest = pack(
            &store,
            include_bytes!("../fixtures/orders/project.flow.json"),
            &author,
        )?;
        let csv_rel: serde_json::Value =
            load(&dir.join("registry").join(&csv_digest).join("release.json"))?;
        assert_eq!(csv_rel["record"]["runtime"], RUNTIME);
        assert!(csv_rel["record"].get("db_bindings").is_none());

        let db_bytes = serde_json::to_vec(&serde_json::json!({
            "version": 2,
            "name": "Sync",
            "steps": [
                {"component": "dbInput", "values": ["zeta_pg", "SELECT id FROM src", "100"], "key": "src", "x": 0, "y": 0},
                {"component": "dbOutput", "values": ["alpha_pg", "public.dst", "Append rows", "500", "Show error"], "key": "dst", "x": 200, "y": 0}
            ],
            "links": [{"from": "src", "to": "dst"}]
        }))?;
        let db_digest = pack(&store, &db_bytes, &author)?;
        approve(&store, &db_digest, &approver, 3600)?;
        let db_rel: serde_json::Value =
            load(&dir.join("registry").join(&db_digest).join("release.json"))?;
        assert_eq!(db_rel["record"]["runtime"], RUNTIME_DB);
        assert_eq!(
            db_rel["record"]["db_bindings"],
            serde_json::json!(["alpha_pg", "zeta_pg"])
        );
        let checked = check(&store, &db_digest, "v1")?;
        assert_eq!(checked.plan.runtime, RUNTIME_DB);
        assert_eq!(checked.plan.db_bindings, ["alpha_pg", "zeta_pg"]);
        assert_eq!(checked.plan.output, "db:alpha_pg/public.dst");

        // The signed policy is handed back to CI separately. A valid policy
        // for a different digest cannot authorize this release.
        let csv_dir = registry(&store, &csv_digest)?;
        let db_dir = registry(&store, &db_digest)?;
        assert!(reference(&store, &csv_digest, &csv_dir, &csv_dir, "orders").is_err());
        assert!(reference(&store, &csv_digest, &csv_dir, &db_dir, "orders").is_err());
        let entry = reference(&store, &db_digest, &db_dir, &db_dir, "sync")?;
        let metadata = serde_json::to_value(entry)?;
        assert_eq!(metadata.as_object().unwrap().len(), 9);
        assert_eq!(metadata["digest"], db_digest);
        assert_eq!(metadata["runtime"], RUNTIME_DB);
        assert_eq!(metadata["release_id"], "sync");
        assert!(metadata.get("db_bindings").is_none());

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
