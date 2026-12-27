//! One active commit per volume. The pending file must precede the permit
//! request and outlive the server acknowledgement. A receipt never permits a
//! second rename. Database outputs additionally require a matching receipt and
//! progress marker in the same destination transaction as the sealed rows.
use crate::{
    control::{Claim, Control, Status},
    postgres::{Proof, Publication, Staged},
    release,
    staging::Counts,
    store::*,
};
use anyhow::{bail, ensure, Context, Result};
use pipecraft_core::workspace::{
    check_input_name, check_name, read_limited, rename_noreplace, require_local,
};
use serde::{Deserialize, Serialize};
use std::{fs, path::PathBuf};

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Prepared,
    Granted,
    Published,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    job: Claim,
    agent: String,
    volume: String,
    scope: Scope,
    authority: Option<String>,
    phase: Phase,
    file: String,
    seal: String,
    output_sha256: String,
    counts: Counts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    database: Option<Proof>,
}

fn pending(store: &Store) -> PathBuf {
    store.root.join("journal").join("pending.json")
}

fn receipt(store: &Store, job: &Claim) -> PathBuf {
    store
        .root
        .join("journal")
        .join(format!("{}.receipt.json", job.run_id))
}

fn clear(store: &Store) -> Result<()> {
    let path = pending(store);
    fs::remove_file(&path)?;
    #[cfg(unix)]
    fs::File::open(path.parent().unwrap())?.sync_all()?;
    Ok(())
}

impl Journal {
    pub fn prepare(
        store: &Store,
        job: &Claim,
        file: &str,
        counts: Counts,
        bytes: &[u8],
    ) -> Result<Self> {
        Self::prepare_inner(store, job, file, counts, bytes, None)
    }

    pub fn prepare_staged(
        store: &Store,
        job: &Claim,
        output: &str,
        staged: Staged,
    ) -> Result<Self> {
        Self::prepare_inner(store, job, output, staged.counts, &staged.bytes, staged.proof)
    }

    fn prepare_inner(
        store: &Store,
        job: &Claim,
        file: &str,
        counts: Counts,
        bytes: &[u8],
        database: Option<Proof>,
    ) -> Result<Self> {
        let record = Self {
            job: job.clone(),
            agent: store.cfg.agent.clone(),
            volume: store.volume.clone(),
            scope: store.cfg.scope.clone(),
            authority: store.cfg.endpoint.clone(),
            phase: Phase::Prepared,
            file: file.into(),
            seal: nonce()?,
            output_sha256: sha(bytes),
            counts,
            database,
        };
        record.validate(store)?;
        ensure!(!receipt(store, job).try_exists()?, "run has a receipt");
        if record.database.is_none() {
            let destination = record.destination(store);
            let dir = destination.parent().unwrap();
            mkdir(dir)?;
            ensure!(
                fs::read_dir(dir)?.next().is_none(),
                "output directory is not empty"
            );
        }
        write(&record.sealed(store), bytes, false)?;
        save(&pending(store), &record, false)?;
        Ok(record)
    }

    fn validate(&self, store: &Store) -> Result<()> {
        self.job.validate()?;
        unhex::<16>(&self.seal)?;
        unhex::<32>(&self.output_sha256)?;
        if let Some(output) = self.file.strip_prefix("db:") {
            // Legacy DB journals only held a project hash and cannot prove
            // publication. Leave them intact for manual reconciliation.
            ensure!(self.database.is_some() && store.cfg.allow_db, "database reconciliation required");
            let (name, target) = output.split_once('/').context("invalid database output")?;
            check_name(name)?;
            crate::policy::check_target(target).map_err(anyhow::Error::msg)?;
        } else {
            ensure!(self.database.is_none(), "unexpected database proof");
            check_input_name(&self.file, &[".csv"])?;
            ensure!(
                !self.file.starts_with('.') && !self.file.contains('~'),
                "journal identity mismatch"
            );
        }
        ensure!(
            self.agent == store.cfg.agent
                && self.volume == store.volume
                && self.scope == store.cfg.scope
                && self.job.binding == self.scope.binding
                && self.authority == store.cfg.endpoint,
            "journal identity mismatch"
        );
        Ok(())
    }

    fn destination(&self, store: &Store) -> PathBuf {
        store
            .root
            .join("output")
            .join(&self.job.run_id)
            .join(&self.file)
    }
    fn sealed(&self, store: &Store) -> PathBuf {
        store.root.join("sealed").join(&self.seal)
    }

    fn publication(&self) -> Option<Publication<'_>> {
        self.database.as_ref().map(|proof| Publication {
            job: &self.job,
            output: &self.file,
            hash: &self.output_sha256,
            rows: self.counts.rows,
            proof,
        })
    }

    fn verify_final(&self, store: &Store) -> Result<()> {
        if let Some(db) = self.publication() {
            return db.reconcile(store, None).context("database receipt verification failed");
        }
        let path = self.destination(store);
        ensure!(
            sha(&read_limited(&path, MAX_OUTPUT)?) == self.output_sha256,
            "published content conflicts with journal"
        );
        let mut files = fs::read_dir(path.parent().unwrap())?;
        ensure!(
            files.next().context("missing output")??.file_name() == self.file.as_str()
                && files.next().is_none(),
            "output directory differs from receipt"
        );
        Ok(())
    }

    fn publish(&mut self, store: &Store) -> Result<()> {
        if let Some(db) = self.publication() {
            if self.phase == Phase::Granted && !receipt(store, &self.job).try_exists()? {
                db.reconcile(store, Some(&self.sealed(store))).context("database commit pending")?;
            }
        } else {
            let path = self.destination(store);
            require_local(&path)?;
            if self.phase == Phase::Granted && !path.try_exists()? {
                let seal = self.sealed(store);
                ensure!(
                    sha(&read_limited(&seal, MAX_OUTPUT)?) == self.output_sha256,
                    "sealed file mismatch"
                );
                rename_noreplace(&seal, &path)?;
            }
        }
        self.verify_final(store)?;
        self.phase = Phase::Published;
        let path = receipt(store, &self.job);
        if path.try_exists()? {
            ensure!(load::<Self>(&path)? == *self, "receipt conflict");
        } else {
            save(&path, self, false)?;
        }
        save(&pending(store), self, true)?;
        Ok(())
    }

    pub fn commit(mut self, store: &Store, api: Option<&Control>, restarting: bool) -> Result<()> {
        self.validate(store)?;
        ensure!(
            api.is_some() == self.authority.is_some(),
            "wrong commit authority"
        );
        let mut granted = self.phase != Phase::Prepared;
        let mut done = false;
        if let Some(api) = api.filter(|_| restarting) {
            match api.status(&self.job)? {
                Status::Cancelled | Status::Queued | Status::Failed if !granted => {
                    ensure!(
                        (self.database.is_some() || !self.destination(store).try_exists()?)
                            && !receipt(store, &self.job).try_exists()?,
                        "ledger contradicts local publication"
                    );
                    let _ = fs::remove_file(self.sealed(store));
                    return clear(store);
                }
                Status::Running if !granted => (),
                Status::Committing => granted = true,
                Status::Done => {
                    // A lost acknowledgement is safe only with matching durable evidence.
                    ensure!(
                        self.phase == Phase::Published && receipt(store, &self.job).try_exists()?,
                        "server completion lacks a local receipt"
                    );
                    done = true;
                }
                _ => bail!("ledger contradicts local permit"),
            }
        }
        if !granted {
            let release = release::check(&store.refresh()?, &self.job.digest, &self.job.binding)?;
            ensure!(
                release.plan.output == self.file
                    && sha(&read_limited(&self.sealed(store), MAX_OUTPUT)?) == self.output_sha256,
                "prepared output no longer matches approved job"
            );
            if release.plan.runtime == RUNTIME_DB {
                crate::postgres::verify_bindings(store, &self.job, &release.plan.db_bindings)?;
            }
            if let Some(api) = api {
                api.permit(&self.job)?;
            }
        }
        if self.phase == Phase::Prepared {
            self.phase = Phase::Granted;
            save(&pending(store), &self, true)?;
        }
        self.publish(store)?;
        if let Some(api) = api.filter(|_| !done) {
            api.finish(&self.job, None)?;
        }
        if self.database.is_some() {
            let seal = self.sealed(store);
            require_local(&seal)?;
            if seal.try_exists()? {
                fs::remove_file(seal)?;
            }
        }
        clear(store)?;
        self.report();
        Ok(())
    }

    fn report(&self) {
        println!(
            "{}",
            serde_json::json!({"run_id": self.job.run_id, "state":"done","rows":self.counts.rows,"rejected":self.counts.rejected})
        );
    }
}

pub fn recover(store: &Store, api: Option<&Control>) -> Result<Option<Claim>> {
    let path = pending(store);
    require_local(&path)?;
    if path.try_exists()? {
        let record = load::<Journal>(&path)?;
        let job = record.job.clone();
        record.commit(store, api, true)?;
        return Ok(Some(job));
    }
    Ok(None)
}

pub fn replay(store: &Store, job: &Claim) -> Result<bool> {
    job.validate()?;
    let path = receipt(store, job);
    require_local(&path)?;
    if !path.try_exists()? {
        return Ok(false);
    }
    let old: Journal = load(&path)?;
    old.validate(store)?;
    ensure!(
        old.phase == Phase::Published && old.job == *job && old.authority.is_none(),
        "receipt conflict, reconcile before retrying"
    );
    old.verify_final(store)?;
    old.report();
    Ok(true)
}
#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::KeyPair;

    struct Case {
        store: Store,
        job: Claim,
    }
    const DATA: &[u8] = include_bytes!("../fixtures/orders/expected.csv");

    impl Drop for Case {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.store.root);
        }
    }
    impl Case {
        fn new() -> Result<Self> {
            let dir = std::env::temp_dir().join(format!("pc-{}", nonce()?));
            let scope = Scope {
                tenant: "test".into(),
                environment: "qa".into(),
                pool: "orders".into(),
                binding: "v1".into(),
            };
            let store = Store::init(&dir, Config::new("node1".into(), scope, None, false))?;
            let (_, author) = release::generate()?;
            let (_, approver) = release::generate()?;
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
            let digest = release::pack(
                &store,
                include_bytes!("../fixtures/orders/project.flow.json"),
                &author,
            )?;
            release::approve(&store, &digest, &approver, 3600)?;
            let job = Claim {
                run_id: "job".into(),
                digest,
                binding: "v1".into(),
                attempt: 1,
                lease_seconds: 60,
                runtime: None,
            };
            Ok(Self { store, job })
        }
        fn prepare(&self) -> Result<Journal> {
            Journal::prepare(
                &self.store,
                &self.job,
                "paid-orders.csv",
                Counts {
                    rows: 9,
                    rejected: 3,
                },
                DATA,
            )
        }
        fn grant(&self) -> Result<Journal> {
            let mut record = self.prepare()?;
            record.phase = Phase::Granted;
            save(&pending(&self.store), &record, true)?;
            Ok(record)
        }
    }

    #[test]
    fn interruption_after_rename_recovers_without_rewriting() -> Result<()> {
        let case = Case::new()?;
        let store = &case.store;
        let record = case.grant()?;
        let path = record.destination(store);
        rename_noreplace(&record.sealed(store), &path)?;
        let modified = fs::metadata(&path)?.modified()?;
        assert!(!receipt(store, &case.job).exists());
        recover(store, None)?;
        assert!(replay(store, &case.job)?);
        assert_eq!(fs::metadata(&path)?.modified()?, modified);
        assert_eq!(fs::read(&path)?, DATA);
        assert!(!pending(store).exists());
        fs::remove_file(&path)?;
        assert!(replay(store, &case.job).is_err());
        assert!(!path.exists());
        Ok(())
    }

    #[test]
    fn never_replace_a_conflict_or_clear_an_unresolved_grant() -> Result<()> {
        let case = Case::new()?;
        let store = &case.store;
        let record = case.grant()?;
        let path = record.destination(store);
        fs::write(&path, b"foreign")?;
        assert!(recover(store, None).is_err());
        assert_eq!(fs::read(&path)?, b"foreign");
        assert!(record.sealed(store).exists());
        assert!(pending(store).exists());
        assert!(!receipt(store, &case.job).exists());
        Ok(())
    }

    #[test]
    fn prepared_checks_live_revocation_and_safety_of_sealed_copy() -> Result<()> {
        let case = Case::new()?;
        let store = &case.store;
        let record = case.prepare()?;
        let mut cfg = store.refresh()?.cfg;
        cfg.revoked_digests.push(case.job.digest.clone());
        save(&store.root.join("agent.json"), &cfg, true)?;
        assert!(recover(store, None).is_err());
        save(&store.root.join("agent.json"), &store.cfg, true)?;
        fs::write(record.sealed(store), b"changed")?;
        assert!(recover(store, None).is_err());
        assert!(!record.destination(store).exists());
        assert!(pending(store).exists());
        Ok(())
    }

    #[test]
    fn altered_assignment_blocks_even_a_granted_attempt() -> Result<()> {
        let mut case = Case::new()?;
        let record = case.grant()?;
        case.store.volume = nonce()?;
        assert!(recover(&case.store, None).is_err());
        assert!(!record.destination(&case.store).exists());
        Ok(())
    }

    #[test]
    fn exclusive_agent_lock_and_scoped_approval() -> Result<()> {
        let case = Case::new()?;
        let store = &case.store;
        let lock = store.lock()?;
        assert!(store.lock().is_err());
        drop(lock);
        drop(store.lock()?);
        assert!(release::check(store, &case.job.digest, "v2").is_err());
        let mut other = store.refresh()?;
        other.cfg.scope.pool = "another".into();
        assert!(release::check(&other, &case.job.digest, "v1").is_err());
        let path = store
            .root
            .join("registry")
            .join(&case.job.digest)
            .join("approval.json");
        let mut approval: serde_json::Value = load(&path)?;
        approval["record"]["scope"]["pool"] = "another".into();
        save(&path, &approval, true)?;
        assert!(release::check(&other, &case.job.digest, "v1").is_err());
        Ok(())
    }

    #[test]
    fn unproven_legacy_database_grant_requires_reconciliation() -> Result<()> {
        let case = Case::new()?;
        let mut record = case.grant()?;
        record.file = "db:pg/public.out_orders".into();
        save(&pending(&case.store), &record, true)?;
        assert!(recover(&case.store, None).is_err());
        assert!(pending(&case.store).exists());
        assert!(!receipt(&case.store, &case.job).exists());
        Ok(())
    }
}
