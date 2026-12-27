mod control;
mod host;
mod journal;
mod metrics;
mod policy;
mod postgres;
mod release;
mod staging;
mod store;
mod supervisor;

use anyhow::{ensure, Result};
use clap::{Parser, Subcommand};
use pipecraft_core::workspace::{
    check_name, read_limited, MAX_CONNECTION_BYTES, MAX_PROJECT_BYTES,
};
use ring::signature::KeyPair;
use std::{path::PathBuf, process::ExitCode, sync::atomic::AtomicBool};
use store::{Config, Scope, Store};

#[derive(Parser)]
#[command(version, about = "PipeCraft native batch agent for Windows and Linux")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Initialize a private state directory. Omit endpoint for offline jobs.
    Init {
        #[arg(long)]
        root: PathBuf,
        #[arg(long, default_value = "node1")]
        agent: String,
        #[command(flatten)]
        scope: Scope,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long)]
        dev_loopback: bool,
        #[arg(long)]
        allow_db: bool,
        /// Read approved releases from a private registry mount, never the control API.
        #[arg(long)]
        private_registry: Option<PathBuf>,
        /// Fetch approved releases over mTLS from the standalone Private Registry URL.
        #[arg(long)]
        private_registry_url: Option<String>,
    },
    /// Generate one signing key pair. Keep the private file outside worker state.
    Keygen {
        #[arg(long)]
        private: PathBuf,
        #[arg(long)]
        public: PathBuf,
    },
    /// Validate and sign an immutable project.
    Pack {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        key: PathBuf,
    },
    /// Authorize a digest for the configured scope and binding revision.
    Approve {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        digest: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value_t = 86400)]
        ttl_seconds: u64,
        /// Verify and import an immutable CI-signed pair into the approver's own state.
        #[arg(long)]
        from: Option<PathBuf>,
        /// Fetch CI-signed release files and push approval.json to the Private Registry URL.
        #[arg(long)]
        registry_url: Option<String>,
    },
    /// Publish to a private registry. A mounted registry also registers the approved reference.
    PublishPrivate {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        digest: String,
        #[arg(long)]
        release_id: Option<String>,
        /// A CI-signed (or approved, for local mount) digest directory.
        #[arg(long)]
        from: PathBuf,
        /// Private registry root writable only by CI. Workers mount this read-only.
        #[arg(long)]
        registry: Option<PathBuf>,
        /// Standalone Private Registry HTTPS origin (mTLS CI role, or loopback in dev mode).
        #[arg(long)]
        registry_url: Option<String>,
    },
    /// Verify the CI release and independent approval, then register metadata over mTLS.
    RegisterPrivate {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        digest: String,
        #[arg(long)]
        release_id: String,
        /// Directory with project.flow.json and release.json.
        #[arg(long)]
        from: PathBuf,
        /// Directory with the approver's signed approval.json.
        #[arg(long)]
        approval_dir: PathBuf,
    },
    /// Verify release, approval, scope and runtime without launching a runner.
    Check {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        digest: String,
    },
    /// Import an approved release directory using the worker's own trust keys.
    InstallRelease {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        digest: String,
        #[arg(long)]
        from: PathBuf,
    },
    /// Copy a closed CSV to the landing directory with its completion marker.
    StageInput {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        input: PathBuf,
    },
    /// Copy a local DB connection profile into the worker's private connections directory.
    BindConnection {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long)]
        file: PathBuf,
    },
    /// Execute an approved job in an offline state directory.
    Run {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        digest: String,
        #[arg(long)]
        run_id: String,
    },
    /// Run a signed synthetic order export in a new offline state directory.
    Demo {
        #[arg(long)]
        root: PathBuf,
    },
    /// Poll the control server in the foreground. Use --once for a single poll.
    Serve {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        once: bool,
    },
    /// Validate a stopped native service's private trust and run its offline sandbox probe.
    ServiceCheck {
        #[arg(long)]
        config: PathBuf,
    },
    /// Inspect or rotate Ed25519 signing public keys (1..=4 per role).
    TrustKeys {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, value_enum)]
        role: release::TrustRole,
        #[arg(long, value_enum)]
        action: release::TrustAction,
        #[arg(long)]
        public: Option<PathBuf>,
    },
    /// Native Windows SCM or Linux systemd entry point.
    Service {
        #[arg(long)]
        config: PathBuf,
    },
    /// Internal isolated child process for database staging.
    #[command(hide = true)]
    DbStage {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        attempt: PathBuf,
        #[arg(long)]
        job: PathBuf,
        #[arg(long)]
        output: String,
        #[arg(long)]
        result: PathBuf,
        #[arg(long)]
        bytes: PathBuf,
    },
}

fn demo(root: PathBuf) -> Result<()> {
    let scope = Scope {
        tenant: "demo".into(),
        environment: "qa".into(),
        pool: "default".into(),
        binding: "v1".into(),
    };
    let store = Store::init(&root, Config::new("demo".into(), scope, None, false))?;
    let (_, release_key) = release::generate()?;
    let (_, approval_key) = release::generate()?;
    store::write(
        &store.root.join("trust/release.pub"),
        release_key.public_key().as_ref(),
        false,
    )?;
    store::write(
        &store.root.join("trust/approval.pub"),
        approval_key.public_key().as_ref(),
        false,
    )?;
    let digest = release::pack(
        &store,
        include_bytes!("../fixtures/orders/project.flow.json"),
        &release_key,
    )?;
    release::approve(&store, &digest, &approval_key, 3600)?;
    supervisor::local(&store, "orders".to_owned(), digest, &AtomicBool::new(false))?;
    let bytes = read_limited(
        &store.root.join("output/orders/paid-orders.csv"),
        store::MAX_OUTPUT,
    )?;
    ensure!(
        bytes == include_bytes!("../fixtures/orders/expected.csv"),
        "unexpected demo output"
    );
    Ok(())
}

fn serve(config: PathBuf, service: bool, once: bool) -> Result<()> {
    host::serve(service, move |stop| {
        supervisor::serve(&config, once, &stop, service).map_err(std::io::Error::other)
    })?;
    Ok(())
}

fn command() -> Result<()> {
    match Cli::parse().command {
        Command::Init {
            root,
            agent,
            scope,
            endpoint,
            dev_loopback,
            allow_db,
            private_registry,
            private_registry_url,
        } => {
            let mut cfg = Config::new(agent, scope, endpoint, dev_loopback);
            cfg.allow_db = allow_db;
            cfg.private_registry = private_registry;
            cfg.private_registry_url = private_registry_url;
            let store = Store::init(&root, cfg)?;
            println!(
                "{}",
                serde_json::json!({
                    "agent": store.cfg.agent,
                    "volume": store.volume,
                    "runtimes": store.cfg.runtimes()
                })
            );
        }
        Command::Demo { root } => demo(root)?,
        Command::Keygen { private, public } => release::keygen(&private, &public)?,
        Command::Pack {
            config,
            project,
            key,
        } => {
            let store = Store::open(&config)?;
            let bytes = read_limited(&store::absolute(&project)?, MAX_PROJECT_BYTES)?;
            let digest = release::pack(&store, &bytes, &release::key(&key)?)?;
            println!("{}", serde_json::json!({"digest":digest}));
        }
        Command::Approve {
            config,
            digest,
            key,
            ttl_seconds,
            from,
            registry_url,
        } => {
            ensure!(
                from.is_none() || registry_url.is_none(),
                "use either --from or --registry-url, not both"
            );
            let store = Store::open(&config)?;
            if let Some(reg_url) = &registry_url {
                let reg = control::RegistryClient::connect(&store, reg_url, "approver.pem")?;
                let tmp = store
                    .root
                    .join("work")
                    .join(format!(".approve-{}", store::nonce()?));
                store::mkdir(&tmp)?;
                let res = (|| -> Result<()> {
                    let project = reg.fetch_file(&digest, "project.flow.json")?;
                    let manifest = reg.fetch_file(&digest, "release.json")?;
                    store::write(&tmp.join("project.flow.json"), &project, false)?;
                    store::write(&tmp.join("release.json"), &manifest, false)?;
                    ensure!(
                        !release::manifest_has_connections(&manifest),
                        "private releases require local bindings"
                    );
                    release::import_signed(&store, &digest, &tmp)?;
                    release::approve(&store, &digest, &release::key(&key)?, ttl_seconds)?;
                    let approval_bytes = release::read_approval_bytes(&store, &digest)?;
                    reg.put_approval(&digest, &approval_bytes)?;
                    println!(
                        "{}",
                        serde_json::json!({"approved": true, "digest": digest, "binding": store.cfg.scope.binding})
                    );
                    Ok(())
                })();
                let _ = std::fs::remove_dir_all(&tmp);
                res?;
            } else {
                if let Some(source) = from {
                    release::import_signed(&store, &digest, &source)?;
                }
                release::approve(&store, &digest, &release::key(&key)?, ttl_seconds)?;
            }
        }
        Command::PublishPrivate {
            config,
            digest,
            from,
            registry,
            registry_url,
            release_id,
        } => {
            ensure!(
                registry.is_some() != registry_url.is_some(),
                "specify exactly one of --registry or --registry-url"
            );
            let store = Store::open(&config)?;
            if let Some(reg_url) = registry_url {
                ensure!(
                    release_id.is_none(),
                    "use register-private after independent approval"
                );
                let bundle = release::read_bundle_for_publish(&store, &digest, &from)?;
                let reg = control::RegistryClient::connect(&store, &reg_url, "ci.pem")?;
                reg.publish_bundle(&digest, &bundle.project, &bundle.release)?;
                println!(
                    "{}",
                    serde_json::json!({
                        "published": true,
                        "digest": digest,
                        "runtime": bundle.runtime,
                        "has_connections": false
                    })
                );
            } else {
                let release_id = release_id
                    .ok_or_else(|| anyhow::anyhow!("--release-id is required with --registry"))?;
                store::id(&release_id)?;
                let registry = registry.unwrap();
                let client = control::Catalog::connect(&store)?;
                let entry = release::publish(&store, &digest, &from, &registry, &release_id)?;
                client.register(&entry)?;
                println!(
                    "{}",
                    serde_json::json!({"registered":true, "digest":digest, "release_id":release_id})
                );
            }
        }
        Command::RegisterPrivate {
            config,
            digest,
            release_id,
            from,
            approval_dir,
        } => {
            let store = Store::open(&config)?;
            let entry = release::reference(&store, &digest, &from, &approval_dir, &release_id)?;
            control::Catalog::connect(&store)?.register(&entry)?;
            println!(
                "{}",
                serde_json::json!({"registered":true, "digest":digest, "release_id":release_id})
            );
        }
        Command::Check { config, digest } => {
            let store = Store::open(&config)?;
            let release = release::check(&store, &digest, &store.cfg.scope.binding)?;
            println!(
                "{}",
                serde_json::json!({
                    "digest": digest,
                    "approved": true,
                    "runtime": release.plan.runtime
                })
            );
        }
        Command::InstallRelease {
            config,
            digest,
            from,
        } => {
            release::install(&Store::open(&config)?, &digest, &from)?;
        }
        Command::StageInput { config, input } => {
            staging::stage_input(&Store::open(&config)?, &input)?
        }
        Command::BindConnection { config, name, file } => {
            let store = Store::open(&config)?;
            check_name(&name)?;
            let src = store::absolute(&file)?;
            let bytes = read_limited(&src, MAX_CONNECTION_BYTES)?;
            let parsed: serde_json::Value =
                serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes))
                    .map_err(|_| anyhow::anyhow!("invalid JSON connection profile"))?;
            ensure!(
                parsed.is_object(),
                "connection profile must be a JSON object"
            );
            let dest = store
                .root
                .join("connections")
                .join(format!("{name}.db.json"));
            store::write(&dest, &bytes, true)?;
            println!(
                "{}",
                serde_json::json!({"binding": name, "installed": true})
            );
        }
        Command::Run {
            config,
            digest,
            run_id,
        } => {
            let store = Store::open(&config)?;
            supervisor::local(&store, run_id, digest, &AtomicBool::new(false))?;
        }
        Command::Serve { config, once } => serve(config, false, once)?,
        Command::ServiceCheck { config } => {
            #[cfg(windows)]
            let _job = host::limit_service()?;
            let state = Store::open(&config)?;
            let _lock = state.lock()?;
            host::check_service(&state)?;
            println!("Service configuration, trust and offline sandbox verified.");
        }
        Command::TrustKeys {
            config,
            role,
            action,
            public,
        } => {
            let store = Store::open(&config)?;
            let report = release::manage_trust_keys(&store, role, action, public.as_deref())?;
            println!("{}", serde_json::to_string(&report)?);
        }
        Command::Service { config } => serve(config, true, false)?,
        Command::DbStage {
            config,
            attempt,
            job,
            output,
            result,
            bytes,
        } => {
            let attempt = store::absolute(&attempt)?;
            let job_path = store::absolute(&job)?;
            let result_path = store::absolute(&result)?;
            let bytes_path = store::absolute(&bytes)?;
            let outcome = (|| -> Result<()> {
                // Intentionally skip store.lock(), trust/client.pem, trust/token,
                // and any control-plane contact in the isolated staging child.
                let store = Store::open(&config)?;
                let claim: control::Claim = store::load(&job_path)?;
                claim.validate()?;
                let project_bytes =
                    read_limited(&attempt.join("project.flow.json"), MAX_PROJECT_BYTES)?;
                let (plan, project) =
                    policy::prepare(&project_bytes).map_err(anyhow::Error::msg)?;
                ensure!(
                    plan.runtime == store::RUNTIME_DB && plan.output == output,
                    "staged job plan mismatch"
                );
                let workspace = pipecraft_core::workspace::Workspace::open_attempt(&attempt)?;
                let cancel = pipecraft_core::error::CancelFlag::new();
                let staged =
                    postgres::stage(&store, &claim, &project, &workspace, &output, &cancel)?;
                store::write(&bytes_path, &staged.bytes, true)?;
                store::save(
                    &result_path,
                    &serde_json::json!({
                        "counts": staged.counts,
                        "proof": staged.proof,
                    }),
                    true,
                )?;
                Ok(())
            })();
            if let Err(err) = outcome {
                let _ = store::save(
                    &result_path,
                    &serde_json::json!({ "error": format!("{err:#}") }),
                    true,
                );
                return Err(err);
            }
        }
    };
    Ok(())
}

fn main() -> ExitCode {
    match command() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("PipeCraft agent: {e}");
            ExitCode::FAILURE
        }
    }
}
