# Export a Studio design to private Git

Use this path to give private CI a portable project. Studio writes one file to a separate Git checkout. It never stages, commits, pushes, signs, approves, or uploads the export.

## Studio

1. Open the job. Guest mode supports offline design export.
2. Select **Publish** or press **Ctrl+Shift+U**. Keep the **Private Git** tab selected.
3. Paste the absolute path to the root of an existing private Git checkout outside the Studio workspace. Use a job ID such as `paid-orders`.
4. Review the JSON preview, especially referenced constants, SQL, mapping expressions, logical binding names and filenames. Remove any sensitive literals.
5. Select **Export design**. Inspect `designs/paid-orders/project.flow.json` and the Git diff in the checkout. Commit the reviewed design through your usual private Git process.

The checkout must be separate from the workspace in both directions. Linked destinations, nested repositories under the design path and non-Git folders are rejected. Studio checks the local Git root offline. Access controls on any remote repository must be managed separately.

## Headless equivalent

Run from the Rust workspace root, substituting your checkout path.

```powershell
cargo run --locked -p pipecraft-app --example export_design -- .\crates\pipecraft-agent\fixtures\orders\project.flow.json C:\Repositories\private-designs paid-orders
```

The command returns the file path, runtime and SHA-256 digest. Identical exports are idempotent. Replacing a different file requires the **Replace** checkbox or `--replace`. Review the headless output file before committing it. Use Git attributes that preserve project bytes across checkouts if you need the Studio and CI digests to match.

## What the design contains

Export applies the worker policy before and after normalization. It upgrades legacy sequences to graphs, assigns deterministic step keys, uses the job ID for the project name and strips step labels, link captions and the original context. Referenced context values become literal settings. Unused variables and context comments are dropped. The built-in orders stay a component reference.

The design contains no workspace files, CSV rows, saved DB profiles, connection credentials, session tokens, signing keys or approval records. The exporter blocks pasted tables, unsupported graph settings, absolute file inputs, unresolved variables and common credential or connection-string patterns. Arbitrary strings, SQL and expressions can still contain sensitive literals. Review those before sharing the file.

For scheduled database jobs use distinct logical bindings for the source and destination. Configure actual connections privately on the worker. Use **Show error** and either **Append rows** or **Upsert by key**. The latter requires a private PostgreSQL worker and 1–8 non-null unique key columns (comma-separated; `int2`, `int4`, `int8`, `uuid`, `text`, `varchar`, `bpchar`, or `date`). See [keyed updates](../../deploy/agent/DATABASE.md#optional-keyed-updates) for privileges, conflicts and replay behavior.

## Release handoff

Use separate CI and approver identities and distinct private keys. Each identity needs its own agent state, scope and trust roots. The following sequence describes the standalone private registry.

1. CI checks out the reviewed commit and runs `pipecraft-agent pack --config <ci-config> --project <project.flow.json> --key <release-key>`. The returned digest identifies the exact packaged bytes.
2. CI calls `pipecraft-agent publish-private --config <ci-config> --digest <digest> --from <ci-state>/registry/<digest> --registry-url <private-registry-origin>`.
3. The independent approver verifies the digest and runs `pipecraft-agent approve --config <approver-config> --digest <digest> --key <approval-key> --registry-url <private-registry-origin>`. Return only the signed `approval.json` to CI through private storage.
4. CI runs `pipecraft-agent register-private --config <ci-config> --digest <digest> --release-id <release-id> --from <ci-state>/registry/<digest> --approval-dir <approval-directory>`. This verifies the approved release and registers its reference over mTLS. Keep package bytes in the customer network.

For a mounted registry, use `approve --from <ci-state>/registry/<digest>` in the approver state. CI can then use `publish-private --from <approved-directory> --registry <mount> --release-id <release-id>` with its config and the same digest.

## Local development and upgrades

**Local development** is a separate SQLite demo that signs and approves on the same machine. It uses a local Docker socket or a loopback console. Only this path can send a full development package to the demo console. DB metadata requires an explicit choice each time. The worker resolves `password_env` locally. Studio excludes raw and DPAPI passwords from development profile metadata. Old releases created with credential bundling may still contain passwords. Review them privately and rotate any affected credentials.

Account sync defaults to publish settings and preferences. Raw contexts and DB profile metadata are available only by explicit selection on a verified local SQLite console. A missing or unknown mode disables these options. Update a legacy demo console alongside Studio so that it returns `private_registry: false` in its configuration and artifact responses. Never include secrets in context values or profile parameters.

Remembered Windows sign-ins are bound to the configured console and trust source. After an upgrade from an older unbound session, sign in once again to remember that session. Desktop editing and private export remain available in Guest mode.

Run `cargo test --locked -p pipecraft-app` to exercise the export, Git isolation, policy, local-development checks, login and configuration sync.
