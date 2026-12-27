//! Private, permit-gated PostgreSQL publisher and read-only source snapshots.
//! No database credentials, rows or driver errors enter the control protocol.
use crate::{
    control::Claim,
    policy,
    staging::{verify_connections_exist, verify_csv, Counts},
    store::*,
};
use anyhow::{ensure, Context, Result};
use pipecraft_core::{
    database::{
        format_pg_literal, open_connection, quote_identifier, quote_single, DbConn, DbError,
        DbParam, DbProfile, DbQueryResult,
    },
    db_schema::{compare_schema, DbColumnSpec, TargetColumns},
    engine::stage_database_project,
    error::CancelFlag,
    project::{Project, Step, UPSERT_BY_KEY},
    table::Table,
    workspace::{check_name, read_limited, require_local, Workspace, MAX_CONNECTION_BYTES},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    time::{Duration, Instant},
};

const PG: &str = "PostgreSQL";

/// No serialized profile or password. Both the binding and the destination
/// installation must still be the same if the agent restarts after a grant.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    profile_sha256: String,
    installation: String,
    relation: u32,
    schema_sha256: String,
    snapshot_sha256: String,
    source_rows: u64,
    batch: usize,
    // Existing append journals contain no upsert metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    upsert: Option<Upsert>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Upsert {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    keys: Vec<String>,
    constraint: String,
    constraint_oid: u32,
    index_oid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    key_types: Vec<String>,
}

impl Upsert {
    fn new(
        key_names: Vec<String>,
        key_types: Vec<String>,
        constraint: String,
        constraint_oid: u32,
        index_oid: u32,
    ) -> Self {
        if key_names.len() == 1 {
            Self {
                key: key_names.into_iter().next(),
                keys: Vec::new(),
                constraint,
                constraint_oid,
                index_oid,
                key_type: key_types.into_iter().next(),
                key_types: Vec::new(),
            }
        } else {
            Self {
                key: None,
                keys: key_names,
                constraint,
                constraint_oid,
                index_oid,
                key_type: None,
                key_types,
            }
        }
    }

    fn key_names(&self) -> Vec<&str> {
        if let Some(k) = &self.key {
            vec![k.as_str()]
        } else {
            self.keys.iter().map(String::as_str).collect()
        }
    }

    #[cfg(test)]
    fn key_types(&self) -> Vec<&str> {
        if let Some(t) = &self.key_type {
            vec![t.as_str()]
        } else {
            self.key_types.iter().map(String::as_str).collect()
        }
    }
}

pub struct Staged {
    pub counts: Counts,
    pub bytes: Vec<u8>,
    pub proof: Option<Proof>,
}

pub(crate) fn binding(store: &Store, name: &str) -> Result<(DbProfile, String)> {
    verify_connections_exist(store, &[name.to_owned()])?;
    let path = store
        .root
        .join("connections")
        .join(format!("{name}.db.json"));
    let bytes = read_limited(&path, MAX_CONNECTION_BYTES)?;
    let mut profile = DbProfile::deserialize(&bytes)?;
    ensure!(
        profile.name == name
            && profile.provider == PG
            && matches!(
                profile.driver.as_str(),
                "" | "PostgreSQL Unicode" | "PostgreSQL Unicode(x64)"
            )
            && !profile.integrated_auth
            && !profile.database.trim().is_empty()
            && !profile.username.trim().is_empty()
            && (profile.extra.is_empty()
                || profile.extra.eq_ignore_ascii_case("SSLMode=verify-full")),
        "unsupported database profile"
    );
    if profile.use_tls {
        // The desktop's PostgreSQL SSLMode=prefer is insufficient for an agent.
        profile.extra = "SSLMode=verify-full".into();
    } else {
        ensure!(
            matches!(profile.host.as_str(), "127.0.0.1" | "::1")
                && profile.extra.is_empty()
                && std::env::var_os("PIPECRAFT_PRODUCTION").is_none_or(|v| v != "1"),
            "unencrypted database connections require a loopback address"
        );
    }
    Ok((profile, sha(&bytes)))
}

fn sql<T>(r: Result<T, DbError>) -> Result<T> {
    r.map_err(|_| anyhow::anyhow!("database statement failed"))
}

fn transaction<T>(
    profile: &DbProfile,
    timeout: u64,
    read_only: bool,
    cancel: &CancelFlag,
    work: impl FnOnce(&mut dyn DbConn) -> Result<T>,
) -> Result<T> {
    let started = Instant::now();
    let mut conn =
        open_connection(profile, cancel).map_err(|_| anyhow::anyhow!("connection failed"))?;
    sql(conn.begin_transaction())?;
    let result = (|| {
        let mode = if read_only {
            "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
        } else {
            "SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE"
        };
        sql(conn.execute(mode, &[], cancel))?;
        sql(conn.execute(
            &format!("SET LOCAL statement_timeout = '{}s'", timeout),
            &[],
            cancel,
        ))?;
        sql(conn.execute(
            &format!("SET LOCAL lock_timeout = '{}s'", timeout.min(10)),
            &[],
            cancel,
        ))?;
        sql(conn.execute(
            &format!("SET LOCAL idle_in_transaction_session_timeout = '{}s'", timeout),
            &[],
            cancel,
        ))?;
        if !read_only {
            sql(conn.execute("SET LOCAL synchronous_commit = on", &[], cancel))?;
        }
        sql(conn.execute("SET LOCAL search_path TO pg_catalog, public", &[], cancel))?;
        let who = sql(conn.query(
            "SELECT current_user, current_database(), current_setting('transaction_read_only')
             FROM pg_catalog.pg_roles WHERE rolname = current_user AND NOT rolsuper
             AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolreplication AND NOT rolbypassrls
             AND session_user = current_user
             AND NOT pg_has_role(current_user, 'pg_execute_server_program', 'MEMBER')
             AND NOT pg_has_role(current_user, 'pg_read_server_files', 'MEMBER')
             AND NOT pg_has_role(current_user, 'pg_write_server_files', 'MEMBER')
             AND (CAST(? AS boolean) = false OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_stat_ssl WHERE pid = pg_backend_pid() AND ssl
             ))",
            &[DbParam::Text(profile.use_tls.to_string())],
            2,
            cancel,
        ))?;
        let expected = if read_only { "on" } else { "off" };
        ensure!(
            who.rows == [[&profile.username, &profile.database, expected]],
            "invalid database identity"
        );
        let value = work(conn.as_mut())?;
        cancel.check()?;
        ensure!(
            started.elapsed() < Duration::from_secs(timeout),
            "database transaction timed out"
        );
        Ok(value)
    })();
    if result.is_err() || read_only {
        conn.rollback();
    } else {
        // A lost commit reply is ambiguous. Reconnect and inspect the durable
        // receipt on the next pass; never infer success from this connection.
        sql(conn.commit())?;
    }
    result
}

// A metadata line followed by CSV records preserves the engine's complete
// typed table without ever deserializing untrusted offsets into its UTF-8 arena.
fn seal(table: &Table) -> Result<Vec<u8>> {
    let mut data = serde_json::to_vec(table.columns())?;
    data.push(b'\n');
    let mut writer = csv::Writer::from_writer(data);
    writer.write_record(table.headers())?;
    for row in 0..table.row_count() {
        writer.write_record((0..table.col_count()).map(|col| table.cell(row, col)))?;
    }
    let bytes = writer.into_inner()?;
    ensure!(
        bytes.len() <= MAX_OUTPUT && !bytes.contains(&0),
        "invalid database stage"
    );
    Ok(bytes)
}

fn unseal(bytes: &[u8]) -> Result<Table> {
    let line = bytes
        .iter()
        .position(|&ch| ch == b'\n')
        .context("invalid database stage")?;
    let columns: Vec<Option<DbColumnSpec>> = serde_json::from_slice(&bytes[..line])?;
    let mut reader = csv::Reader::from_reader(&bytes[line + 1..]);
    let mut data = Table::new(&reader.headers()?.iter().collect::<Vec<_>>())?;
    ensure!(data.col_count() == columns.len(), "invalid database stage");
    data.set_columns(columns);
    for record in reader.records() {
        data.push_row(&record?.iter().collect::<Vec<_>>())?;
    }
    Ok(data)
}

fn source_table(result: DbQueryResult, limit: usize, cancel: &CancelFlag) -> Result<Table> {
    ensure!(
        result.rows.len() <= limit,
        "database source exceeds row limit"
    );
    let mut table = Table::new(&result.columns)?;
    ensure!(
        result.specs.len() == table.col_count() && table.headers() == result.columns,
        "invalid source columns"
    );
    table.set_columns(result.specs.into_iter().map(Some).collect());
    for row in result.rows {
        cancel.check()?;
        table.push_row(&row)?;
    }
    Ok(table)
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SourcePin {
    release: String,
    profile: String,
    content: String,
}

fn snapshot(
    store: &Store,
    job: &Claim,
    step: &Step,
    profile: &DbProfile,
    profile_hash: String,
    cancel: &CancelFlag,
) -> Result<(Table, String)> {
    let dir = store.root.join("snapshots").join(&job.run_id);
    let path = dir.join("source.rows");
    let manifest = dir.join("source.json");
    require_local(&path)?;
    require_local(&manifest)?;
    let (query, limit) = policy::source_slice(&step.values).map_err(anyhow::Error::msg)?;
    if manifest.try_exists()? {
        let pin: SourcePin = load(&manifest)?;
        let bytes = read_limited(&path, MAX_OUTPUT)?;
        ensure!(
            pin.release == job.digest && pin.profile == profile_hash && pin.content == sha(&bytes),
            "database snapshot changed"
        );
        return Ok((unseal(&bytes)?, pin.content));
    }
    ensure!(
        job.attempt == 1 && !path.try_exists()?,
        "missing previous database snapshot"
    );
    let data = transaction(profile, store.cfg.timeout_seconds, true, cancel, |conn| {
        let sql_text = format!(
            "SELECT * FROM (\n{query}\n) AS pc_source LIMIT {}",
            limit + 1
        );
        let result = sql(conn.query(&sql_text, &[], limit + 1, cancel))?;
        source_table(result, limit, cancel)
    })?;
    let bytes = seal(&data)?;
    let content = sha(&bytes);
    write(&path, &bytes, false)?;
    save(
        &manifest,
        &SourcePin {
            release: job.digest.clone(),
            profile: profile_hash,
            content: content.clone(),
        },
        false,
    )?;
    Ok((data, content))
}

fn destination(output: &str) -> Result<(&str, String)> {
    let (name, target) = output
        .strip_prefix("db:")
        .and_then(|s| s.split_once('/'))
        .context("invalid output")?;
    check_name(name)?;
    policy::check_target(target).map_err(anyhow::Error::msg)?;
    let quoted = quote_identifier(PG, target);
    Ok((
        name,
        if target.contains('.') {
            quoted
        } else {
            format!("public.{quoted}")
        },
    ))
}

fn identity(conn: &mut dyn DbConn, target: &str, cancel: &CancelFlag) -> Result<(String, u32)> {
    // Only durable, ordinary tables. The DBA provisions the private receipt
    // schema; no job can install or change it.
    // Keep the name bound to this relation until COMMIT even during a DDL race.
    sql(conn.execute(
        &format!("LOCK TABLE {target}, pipecraft.installation, pipecraft.receipts, pipecraft.progress IN ACCESS SHARE MODE"),
        &[],
        cancel,
    ))?;
    // A partial schema restore must never leave a seemingly usable table
    // without its unique receipt or either half of the progress invariant.
    let evidence_keys = sql(conn.query(
        "WITH evidence AS (
            SELECT r.oid, ARRAY[a.attnum,b.attnum] AS key_columns
            FROM pg_catalog.pg_class r
            JOIN pg_catalog.pg_attribute a ON a.attrelid = r.oid AND a.attname = 'run_id'
            JOIN pg_catalog.pg_attribute b ON b.attrelid = r.oid AND b.attname = 'output_id'
            WHERE r.oid IN ('pipecraft.receipts'::regclass, 'pipecraft.progress'::regclass)
         )
         SELECT count(*)::text FROM evidence e
         WHERE EXISTS (
             SELECT 1 FROM pg_catalog.pg_constraint p JOIN pg_catalog.pg_index i ON i.indexrelid = p.conindid
             WHERE p.conrelid = e.oid AND p.contype = 'p' AND p.conkey = e.key_columns
             AND p.convalidated AND NOT p.condeferrable AND i.indisvalid AND i.indisready
         ) AND EXISTS (
             SELECT 1 FROM pg_catalog.pg_constraint f JOIN evidence other ON other.oid = f.confrelid
             WHERE f.conrelid = e.oid AND f.contype = 'f' AND f.convalidated
             AND other.oid <> e.oid AND f.conkey = e.key_columns AND f.confkey = other.key_columns
             AND (e.oid <> 'pipecraft.receipts'::regclass OR f.condeferred)
         )",
        &[],
        1,
        cancel,
    ))?;
    ensure!(evidence_keys.rows == [["2"]], "invalid publication evidence keys");
    let result = sql(conn.query(
        "SELECT i.installation_id::text, c.oid::text
         FROM pipecraft.installation AS i CROSS JOIN pg_catalog.pg_class AS c
         WHERE c.oid = pg_catalog.to_regclass(?) AND c.relkind = 'r' AND c.relpersistence = 'p'
         AND NOT pg_is_in_recovery() AND current_setting('fsync') = 'on'
         AND NOT has_database_privilege(current_database(), 'CREATE')
         AND NOT has_schema_privilege('pipecraft', 'CREATE')
         AND NOT has_schema_privilege(c.relnamespace, 'CREATE')
         AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a
                         WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                         AND (a.attgenerated <> '' OR a.attidentity <> ''))
         AND NOT has_any_column_privilege('pipecraft.installation', 'INSERT, UPDATE')
         AND NOT has_table_privilege('pipecraft.installation', 'DELETE, TRUNCATE, TRIGGER')
         AND NOT has_any_column_privilege('pipecraft.receipts', 'UPDATE')
         AND NOT has_any_column_privilege('pipecraft.progress', 'UPDATE')
         AND (SELECT count(*) FROM pg_catalog.pg_class AS t
              WHERE t.oid IN (c.oid, 'pipecraft.receipts'::regclass, 'pipecraft.progress'::regclass)
              AND t.relkind = 'r' AND t.relpersistence = 'p'
              AND NOT t.relrowsecurity AND NOT t.relhasrules
              AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger
                              WHERE tgrelid = t.oid AND NOT tgisinternal AND tgenabled <> 'D')
              AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_inherits
                              WHERE inhrelid = t.oid OR inhparent = t.oid)
              AND has_table_privilege(t.oid, 'SELECT') AND has_table_privilege(t.oid, 'INSERT')
              AND NOT has_table_privilege(t.oid, 'DELETE, TRUNCATE, TRIGGER')) = 3",
        &[DbParam::Text(target.into())],
        2,
        cancel,
    ))?;
    ensure!(
        result.rows.len() == 1 && result.rows[0].len() == 2,
        "invalid database target"
    );
    Ok((result.rows[0][0].clone(), result.rows[0][1].parse()?))
}

fn is_leap_year(year: u32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn canonicalize_key_cell(raw: &str, key_type: &str, typmod: i32) -> Result<String> {
    match key_type {
        "int2" | "int4" | "int8" => {
            let value = raw.parse::<i64>().context("invalid upsert key")?;
            let valid = match key_type {
                "int2" => i16::try_from(value).is_ok(),
                "int4" => i32::try_from(value).is_ok(),
                "int8" => true,
                _ => false,
            };
            ensure!(valid, "invalid upsert key");
            Ok(value.to_string())
        }
        "uuid" => {
            let bytes = raw.as_bytes();
            let valid = match bytes.len() {
                36 => {
                    bytes[8] == b'-'
                        && bytes[13] == b'-'
                        && bytes[18] == b'-'
                        && bytes[23] == b'-'
                        && bytes.iter().enumerate().all(|(i, b)| {
                            matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit()
                        })
                }
                32 => bytes.iter().all(u8::is_ascii_hexdigit),
                _ => false,
            };
            ensure!(valid, "invalid upsert key");
            Ok(bytes
                .iter()
                .filter(|&&b| b != b'-')
                .map(|b| (b.to_ascii_lowercase()) as char)
                .collect())
        }
        "text" | "varchar" | "bpchar" => {
            ensure!(!raw.is_empty(), "invalid upsert key");
            if typmod > 4 && matches!(key_type, "varchar" | "bpchar") {
                let max_chars = (typmod - 4) as usize;
                ensure!(raw.chars().count() <= max_chars, "invalid upsert key");
            }
            if key_type == "bpchar" {
                Ok(raw.trim_end_matches(' ').to_owned())
            } else {
                Ok(raw.to_owned())
            }
        }
        "date" => {
            let b = raw.as_bytes();
            ensure!(
                b.len() == 10
                    && b[4] == b'-'
                    && b[7] == b'-'
                    && b.iter()
                        .enumerate()
                        .all(|(i, c)| matches!(i, 4 | 7) || c.is_ascii_digit()),
                "invalid upsert key"
            );
            let year: u32 = raw[0..4].parse().context("invalid upsert key")?;
            let month: u32 = raw[5..7].parse().context("invalid upsert key")?;
            let day: u32 = raw[8..10].parse().context("invalid upsert key")?;
            let max_day = match month {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                2 if is_leap_year(year) => 29,
                2 => 28,
                _ => 0,
            };
            ensure!(
                (1..=9999).contains(&year) && (1..=max_day).contains(&day),
                "invalid upsert key"
            );
            Ok(raw.to_owned())
        }
        _ => anyhow::bail!("unsupported upsert key type"),
    }
}

// Validate and canonicalize every scalar or composite key tuple across all rows
// before asking for a permit (catching e.g. 003 vs 3, UUID case/hyphen variants,
// bpchar trailing-space equivalence, varchar/bpchar length overflow, invalid dates).
fn check_key_values(
    data: &Table,
    key_names: &[&str],
    key_types: &[&str],
    key_typmods: &[i32],
) -> Result<()> {
    ensure!(
        !key_names.is_empty()
            && key_names.len() == key_types.len()
            && key_names.len() == key_typmods.len(),
        "invalid key metadata"
    );
    let mut indices = Vec::with_capacity(key_names.len());
    for key in key_names {
        let index = data
            .headers()
            .iter()
            .position(|name| name == key)
            .context("missing upsert key")?;
        ensure!(!indices.contains(&index), "duplicate upsert key column");
        indices.push(index);
    }
    ensure!(data.col_count() > key_names.len(), "missing upsert values");
    let mut seen: HashSet<Vec<String>> = HashSet::with_capacity(data.row_count());
    for row in 0..data.row_count() {
        let mut tuple = Vec::with_capacity(indices.len());
        for ((&index, &key_type), &typmod) in
            indices.iter().zip(key_types.iter()).zip(key_typmods.iter())
        {
            tuple.push(canonicalize_key_cell(data.cell(row, index), key_type, typmod)?);
        }
        ensure!(seen.insert(tuple), "invalid or duplicate upsert key");
    }
    Ok(())
}

fn upsert_policy(
    conn: &mut dyn DbConn,
    target: &str,
    keys: &[&str],
    data: &Table,
    cancel: &CancelFlag,
) -> Result<Upsert> {
    let normalized = policy::parse_keys(&keys.join(",")).map_err(anyhow::Error::msg)?;
    ensure!(
        normalized.len() == keys.len()
            && normalized
                .iter()
                .zip(keys.iter())
                .all(|(parsed, raw)| parsed == raw),
        "invalid upsert key list"
    );
    let placeholders = vec!["?"; keys.len()].join(", ");
    let query = format!(
        "SELECT u.conname::text, u.oid::text, u.conindid::text,
                a.attname::text, t.typname::text, a.atttypmod::text
         FROM pg_catalog.pg_constraint u
         JOIN pg_catalog.pg_attribute a ON a.attrelid = u.conrelid AND a.attnum = ANY(u.conkey)
         JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
         WHERE u.oid = (
             SELECT c.oid
             FROM pg_catalog.pg_constraint c
             JOIN pg_catalog.pg_index i ON i.indexrelid = c.conindid
             WHERE c.conrelid = pg_catalog.to_regclass(?)
               AND c.contype IN ('p', 'u') AND c.convalidated AND NOT c.condeferrable
               AND i.indisunique AND i.indisvalid AND i.indisready AND i.indimmediate
               AND i.indpred IS NULL AND i.indexprs IS NULL
               AND array_length(c.conkey, 1) = CAST(? AS integer)
               AND (
                   SELECT count(*) FROM pg_catalog.pg_attribute k
                   JOIN pg_catalog.pg_type kt ON kt.oid = k.atttypid
                   WHERE k.attrelid = c.conrelid AND k.attnum = ANY(c.conkey)
                     AND k.attname IN ({placeholders})
                     AND k.attnotnull AND NOT k.attisdropped
                     AND k.attgenerated = '' AND k.attidentity = ''
                     AND kt.oid IN (
                         'int2'::regtype, 'int4'::regtype, 'int8'::regtype,
                         'uuid'::regtype, 'text'::regtype, 'varchar'::regtype,
                         'bpchar'::regtype, 'date'::regtype
                     )
                     AND NOT has_column_privilege(c.conrelid, k.attnum, 'UPDATE')
               ) = CAST(? AS integer)
               AND EXISTS (
                   SELECT 1 FROM pg_catalog.pg_attribute col
                   WHERE col.attrelid = c.conrelid AND col.attnum > 0 AND NOT col.attisdropped
                     AND NOT (col.attnum = ANY(c.conkey))
               )
               AND NOT EXISTS (
                   SELECT 1 FROM pg_catalog.pg_attribute col
                   WHERE col.attrelid = c.conrelid AND col.attnum > 0 AND NOT col.attisdropped
                     AND NOT (col.attnum = ANY(c.conkey))
                     AND NOT has_column_privilege(c.conrelid, col.attnum, 'UPDATE')
               )
             ORDER BY c.contype, c.oid
             LIMIT 1
         )
         ORDER BY a.attname"
    );
    let mut params = Vec::with_capacity(keys.len() + 3);
    params.push(DbParam::Text(target.to_owned()));
    params.push(DbParam::Text(keys.len().to_string()));
    for key in keys {
        params.push(DbParam::Text((*key).to_owned()));
    }
    params.push(DbParam::Text(keys.len().to_string()));
    let rows = sql(conn.query(&query, &params, keys.len() + 1, cancel))?.rows;
    ensure!(
        rows.len() == keys.len() && rows.iter().all(|r| r.len() == 6),
        "invalid upsert key constraint or privileges"
    );
    let constraint = rows[0][0].clone();
    let constraint_oid: u32 = rows[0][1].parse()?;
    let index_oid: u32 = rows[0][2].parse()?;
    ensure!(
        rows.iter()
            .all(|r| r[0] == constraint && r[1] == rows[0][1] && r[2] == rows[0][2]),
        "invalid key metadata"
    );
    let mut by_col: BTreeMap<&str, (&str, i32)> = BTreeMap::new();
    for row in &rows {
        let typmod: i32 = row[5].parse()?;
        by_col.insert(row[3].as_str(), (row[4].as_str(), typmod));
    }
    let mut key_names = Vec::with_capacity(keys.len());
    let mut key_types = Vec::with_capacity(keys.len());
    let mut key_typmods = Vec::with_capacity(keys.len());
    for &key in keys {
        let &(ty, typmod) = by_col.get(key).context("invalid key metadata")?;
        key_names.push(key.to_owned());
        key_types.push(ty.to_owned());
        key_typmods.push(typmod);
    }
    let type_refs: Vec<&str> = key_types.iter().map(String::as_str).collect();
    check_key_values(data, keys, &type_refs, &key_typmods)?;
    Ok(Upsert::new(
        key_names,
        key_types,
        constraint,
        constraint_oid,
        index_oid,
    ))
}

fn validate_schema(
    conn: &mut dyn DbConn,
    target: &str,
    data: &Table,
    upsert: Option<&Upsert>,
    cancel: &CancelFlag,
) -> Result<(String, Vec<bool>)> {
    let desc = sql(conn.query(
        &format!("SELECT * FROM {target} WHERE false"),
        &[],
        0,
        cancel,
    ))?;
    // Resolve quoted names exactly and reject hidden target defaults before
    // publication. ODBC schema comparison alone may fold case.
    ensure!(
        desc.columns.len() == data.col_count()
            && data.headers().iter().all(|name| name.len() <= 63 && desc.columns.contains(name)),
        "target columns differ from approved output"
    );
    // Keep the original fingerprint for outstanding append grants.
    let schema = match upsert {
        None => sha(&serde_json::to_vec(&(&desc.columns, &desc.specs))?),
        Some(op) => sha(&serde_json::to_vec(&(&desc.columns, &desc.specs, op))?),
    };
    let mut cols = TargetColumns::new(PG);
    for (name, ty) in desc.columns.into_iter().zip(desc.specs) {
        cols.insert(&name, ty)
            .map_err(|_| anyhow::anyhow!("ambiguous target column"))?;
    }
    let report = compare_schema(
        PG,
        target,
        data.headers(),
        data.columns(),
        Some(&cols),
        "Show error",
    )?;
    ensure!(report.error().is_none(), "incompatible database schema");
    let nulls = report
        .columns
        .iter()
        .enumerate()
        .map(|(i, col)| col.native_scalar && data.column_spec(i).is_some_and(|ty| ty.is_scalar()))
        .collect();
    Ok((schema, nulls))
}

/// Recheck binding revisions after staging, immediately before asking for a permit.
/// Recovery of a confirmed grant needs only the pinned publisher and the seal.
pub fn verify_bindings(store: &Store, job: &Claim, names: &[String]) -> Result<()> {
    let path = store
        .root
        .join("snapshots")
        .join(&job.run_id)
        .join("bindings.json");
    let pinned: BTreeMap<String, String> = load(&path)?;
    ensure!(pinned.len() == names.len(), "database bindings changed");
    for name in names {
        ensure!(
            pinned.get(name) == Some(&binding(store, name)?.1),
            "database binding changed"
        );
    }
    Ok(())
}

pub fn stage(
    store: &Store,
    job: &Claim,
    project: &Project,
    workspace: &Workspace,
    output: &str,
    cancel: &CancelFlag,
) -> Result<Staged> {
    let mut source = None;
    let dir = store.root.join("snapshots").join(&job.run_id);
    // Pin the destination before the source query. A lease retry must not
    // silently retarget a snapshot if an administrator replaced a profile.
    let mut profiles = BTreeMap::new();
    let mut hashes = BTreeMap::new();
    for step in project
        .steps
        .iter()
        .filter(|s| matches!(s.id.as_str(), "dbInput" | "dbOutput"))
    {
        let (profile, hash) = binding(store, &step.values[0])?;
        hashes.insert(step.values[0].clone(), hash.clone());
        profiles.insert(step.id.as_str(), (profile, hash));
    }
    if let (Some((reader, _)), Some((publisher, _))) =
        (profiles.get("dbInput"), profiles.get("dbOutput"))
    {
        ensure!(
            reader.username != publisher.username,
            "use distinct database identities"
        );
    }
    let pin = dir.join("bindings.json");
    require_local(&pin)?;
    if pin.try_exists()? {
        ensure!(
            load::<BTreeMap<String, String>>(&pin)? == hashes,
            "database bindings changed"
        );
    } else {
        ensure!(job.attempt == 1, "missing previous binding revisions");
        save(&pin, &hashes, false)?;
    }
    let mut snapshot_sha256 = sha(&read_limited(&dir.join("snapshot.json"), 64 * 1024)?);
    if let Some(step) = project.steps.iter().find(|s| s.id == "dbInput") {
        let (profile, profile_hash) = profiles.remove("dbInput").context("missing reader")?;
        let (data, hash) = snapshot(store, job, step, &profile, profile_hash, cancel)?;
        source = Some(data);
        snapshot_sha256 = sha(format!("{snapshot_sha256}:{hash}").as_bytes());
    }
    let (result, table) = stage_database_project(workspace, project, source, cancel)?;
    let rejected = result.rejected.values().map(|s| s.total_rows as u64).sum();
    let rows_at = |i: usize| -> Result<u64> {
        Ok(result.frames[i]
            .as_ref()
            .context("missing result")?
            .total_rows as u64)
    };
    if let Some(table) = table {
        ensure!(result.exported_files.is_empty(), "unexpected file writer");
        let step = project
            .steps
            .iter()
            .find(|s| s.id == "dbOutput")
            .context("missing database target")?;
        let (name, target) = destination(output)?;
        let (profile, profile_sha256) = profiles.remove("dbOutput").context("missing publisher")?;
        ensure!(profile.name == name, "unapproved output");
        let (installation, relation, schema_sha256, upsert) =
            transaction(&profile, store.cfg.timeout_seconds, true, cancel, |conn| {
                let (installation, relation) = identity(conn, &target, cancel)?;
                let upsert = if step.values[2] == UPSERT_BY_KEY {
                    ensure!(
                        store.cfg.uses_private_registry() && store.cfg.endpoint.is_some(),
                        "upsert requires a private worker with a control endpoint"
                    );
                    let parsed_keys =
                        policy::parse_keys(&step.values[5]).map_err(anyhow::Error::msg)?;
                    let key_refs: Vec<&str> = parsed_keys.iter().map(String::as_str).collect();
                    Some(upsert_policy(conn, &target, &key_refs, &table, cancel)?)
                } else {
                    ensure!(step.values[2] == "Append rows", "unsupported database action");
                    None
                };
                let (schema, _) = validate_schema(conn, &target, &table, upsert.as_ref(), cancel)?;
                ensure!(
                    evidence(conn, job, output, cancel)?.is_none(),
                    "run already has remote evidence"
                );
                Ok((installation, relation, schema, upsert))
            })?;
        let mut source_rows = 0;
        for (idx, step) in project.steps.iter().enumerate() {
            if matches!(step.id.as_str(), "dbInput" | "sample" | "generate" | "read") {
                source_rows += rows_at(idx)?;
            }
        }
        let proof = Proof {
            profile_sha256,
            installation,
            relation,
            schema_sha256,
            snapshot_sha256,
            source_rows,
            batch: step.values[3].parse()?,
            upsert,
        };
        Ok(Staged {
            counts: Counts {
                rows: table.row_count() as u64,
                rejected,
            },
            bytes: seal(&table)?,
            proof: Some(proof),
        })
    } else {
        ensure!(result.exported_files == [output], "unapproved output");
        let idx = project
            .steps
            .iter()
            .position(|s| s.id == "write")
            .context("missing writer")?;
        let counts = Counts {
            rows: rows_at(idx)?,
            rejected,
        };
        let bytes = read_limited(&workspace.output_dir().join(output), MAX_OUTPUT)?;
        verify_csv(&bytes, counts.rows)?;
        Ok(Staged {
            counts,
            bytes,
            proof: None,
        })
    }
}

// FULL JOIN also detects a missing receipt with orphaned progress after an
// inconsistent restore. Partial evidence must never authorize another insert.
fn evidence(
    conn: &mut dyn DbConn,
    job: &Claim,
    output: &str,
    cancel: &CancelFlag,
) -> Result<Option<Vec<String>>> {
    let mut rows = sql(conn.query(
        "SELECT r.release_sha256, r.output_sha256, r.row_count::text, r.binding,
                p.snapshot_sha256, p.source_rows::text
         FROM pipecraft.receipts AS r FULL JOIN pipecraft.progress AS p USING (run_id, output_id)
         WHERE run_id = ? AND output_id = ?",
        &[
            DbParam::Text(job.run_id.clone()),
            DbParam::Text(output.into()),
        ],
        2,
        cancel,
    ))?
    .rows;
    ensure!(rows.len() <= 1, "duplicate publication evidence");
    Ok(rows.pop())
}

fn insert_rows(
    conn: &mut dyn DbConn,
    target: &str,
    table: &Table,
    proof: &Proof,
    deadline: Instant,
    cancel: &CancelFlag,
) -> Result<()> {
    let conflict = if let Some(op) = &proof.upsert {
        let key_names = op.key_names();
        let current = upsert_policy(conn, target, &key_names, table, cancel)?;
        ensure!(&current == op, "upsert key constraint changed");
        let key_set: HashSet<&str> = key_names.into_iter().collect();
        let assignments: Vec<_> = table
            .headers()
            .iter()
            .filter(|h| !key_set.contains(h.as_str()))
            .map(|h| {
                let name = quote_single(PG, h);
                format!("{name} = EXCLUDED.{name}")
            })
            .collect();
        ensure!(!assignments.is_empty(), "missing upsert values");
        format!(
            " ON CONFLICT ON CONSTRAINT {} DO UPDATE SET {}",
            quote_single(PG, &op.constraint),
            assignments.join(", ")
        )
    } else {
        String::new()
    };
    let (schema, blank_is_null) =
        validate_schema(conn, target, table, proof.upsert.as_ref(), cancel)?;
    ensure!(proof.schema_sha256 == schema, "database schema changed");
    let columns: Vec<_> = table
        .headers()
        .iter()
        .map(|h| quote_single(PG, h))
        .collect();
    let prefix = format!(
        "WITH pc_written AS (INSERT INTO {target} ({}) VALUES ",
        columns.join(", ")
    );
    let mut row = 0;
    while row < table.row_count() {
        ensure!(Instant::now() < deadline, "database publication timed out");
        let mut statement = prefix.clone();
        let first = row;
        while row < table.row_count() && row - first < proof.batch.min(1000) {
            if row != first {
                if statement.len() >= 1_000_000 {
                    break;
                }
                statement.push(',');
            }
            statement.push('(');
            for (i, is_null) in blank_is_null.iter().enumerate() {
                if i > 0 {
                    statement.push(',');
                }
                let cell = table.cell(row, i);
                format_pg_literal(&mut statement, cell, *is_null && cell.is_empty())?;
            }
            statement.push(')');
            row += 1;
        }
        // SQLRowCount is driver-dependent. RETURNING also detects suppressed
        // rows, for example a trigger that returned NULL.
        statement.push_str(&conflict);
        statement.push_str(" RETURNING 1) SELECT count(*)::text FROM pc_written");
        let inserted = sql(conn.query(&statement, &[], 2, cancel))?;
        ensure!(
            inserted.rows == [[(row - first).to_string()]],
            "database insert count mismatch"
        );
    }
    Ok(())
}

pub struct Publication<'a> {
    pub job: &'a Claim,
    pub output: &'a str,
    pub hash: &'a str,
    pub rows: u64,
    pub proof: &'a Proof,
}

impl Publication<'_> {
    fn expected(&self) -> [String; 6] {
        [
            self.job.digest.clone(),
            self.hash.to_owned(),
            self.rows.to_string(),
            self.job.binding.clone(),
            self.proof.snapshot_sha256.clone(),
            self.proof.source_rows.to_string(),
        ]
    }

    /// A seal may be supplied only for a confirmed grant with no local receipt.
    /// A published attempt is verification-only, including after DB restores.
    pub fn reconcile(&self, store: &Store, seal: Option<&std::path::Path>) -> Result<()> {
        let cancel = CancelFlag::new();
        let proof = self.proof;
        let deadline = Instant::now() + Duration::from_secs(store.cfg.timeout_seconds);
        ensure!(
            store.cfg.allow_db
                && (1..=10_000).contains(&proof.batch)
                && (proof.upsert.is_none()
                    || (store.cfg.uses_private_registry() && store.cfg.endpoint.is_some())),
            "unsupported publication"
        );
        let (name, target) = destination(self.output)?;
        let (profile, hash) = binding(store, name)?;
        ensure!(proof.profile_sha256 == hash, "database binding changed");
        transaction(
            &profile,
            store.cfg.timeout_seconds,
            seal.is_none(),
            &cancel,
            |conn| {
                let (installation, relation) = identity(conn, &target, &cancel)?;
                ensure!(
                    proof.installation == installation && proof.relation == relation,
                    "database target changed"
                );
                let job = self.job;
                let expected = self.expected();
                if let Some(found) = evidence(conn, job, self.output, &cancel)? {
                    ensure!(found == expected, "conflicting database receipt");
                    return Ok(());
                }
                let bytes = read_limited(seal.context("missing database receipt")?, MAX_OUTPUT)?;
                ensure!(sha(&bytes) == self.hash, "sealed database rows changed");
                let table = unseal(&bytes)?;
                ensure!(
                    table.row_count() as u64 == self.rows,
                    "sealed database row count mismatch"
                );
                let text = |s: &str| DbParam::Text(s.into());
                // The primary key serializes conflicting publishers before the
                // first target row is inserted. Any subsequent error rolls it back.
                sql(conn.execute(
                    "INSERT INTO pipecraft.receipts
                     (run_id, output_id, release_sha256, output_sha256, row_count, binding)
                     VALUES (?, ?, ?, ?, CAST(? AS bigint), ?)",
                    &[
                        text(&job.run_id),
                        text(self.output),
                        text(&job.digest),
                        text(self.hash),
                        text(&self.rows.to_string()),
                        text(&job.binding),
                    ],
                    &cancel,
                ))?;
                insert_rows(conn, &target, &table, proof, deadline, &cancel)?;
                sql(conn.execute(
                    "INSERT INTO pipecraft.progress (run_id, output_id, snapshot_sha256, source_rows)
                     VALUES (?, ?, ?, CAST(? AS bigint))",
                    &[
                        text(&job.run_id),
                        text(self.output),
                        text(&proof.snapshot_sha256),
                        text(&proof.source_rows.to_string()),
                    ],
                    &cancel,
                ))?;
                let found = evidence(conn, job, self.output, &cancel)?
                    .context("missing database receipt")?;
                ensure!(found == expected, "incomplete database receipt");
                Ok(())
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn stage_round_trip_preserves_types_single_empty_rows_and_quoted_data() -> Result<()> {
        let mut table = Table::new(&["label"])?;
        table.set_column_spec(0, Some(DbColumnSpec::new("TEXT", 0, 0, 0, Some(true))));
        let cells = ["", "line\nbreak", "café, \"quote\"", "ปากกา", "\\", ""];
        for value in cells {
            table.push_row(&[value])?;
        }
        let bytes = seal(&table)?;
        let restored = unseal(&bytes)?;
        assert_eq!(restored.columns(), table.columns());
        assert_eq!(restored.row_count(), cells.len());
        for (idx, value) in cells.into_iter().enumerate() {
            assert_eq!(restored.cell(idx, 0), value);
        }
        assert!(unseal(b"[]\nname\nvalue\n").is_err());
        table.push_row(&["nul\0value"])?;
        assert!(seal(&table).is_err());
        Ok(())
    }

    #[test]
    fn upsert_requires_a_distinct_integer_key_for_every_input_row() -> Result<()> {
        let mut rows = Table::new(&["id", "value"])?;
        rows.push_row(&["03", "a"])?;
        rows.push_row(&["-5", "b"])?;
        assert!(check_key_values(&rows, &["id"], &["int2"], &[-1]).is_ok());
        assert!(check_key_values(&rows, &["ID"], &["int4"], &[-1]).is_err());
        rows.push_row(&["65536", "c"])?;
        assert!(check_key_values(&rows, &["id"], &["int2"], &[-1]).is_err());
        assert!(check_key_values(&rows, &["id"], &["int4"], &[-1]).is_ok());
        rows.push_row(&["3", "d"])?;
        assert!(check_key_values(&rows, &["id"], &["int8"], &[-1]).is_err());
        let mut blanks = Table::new(&["id", "value"])?;
        blanks.push_row(&["", "a"])?;
        assert!(check_key_values(&blanks, &["id"], &["int8"], &[-1]).is_err());
        Ok(())
    }

    #[test]
    fn upsert_supports_composite_and_multi_type_keys_and_canonicalizes_uniqueness() -> Result<()> {
        // Parse keys validation.
        assert_eq!(
            policy::parse_keys("tenant_id, order_id").unwrap(),
            vec!["tenant_id", "order_id"]
        );
        for bad in [
            "",
            "id,",
            ",id",
            "id, ",
            "id, ,code",
            "id, id",
            "public.id",
            "a,b,c,d,e,f,g,h,i",
        ] {
            assert!(policy::parse_keys(bad).is_err(), "expected err for {bad:?}");
        }

        // Single-key JSON compatibility vs composite-key JSON shape.
        let single = Upsert::new(vec!["id".into()], vec!["int4".into()], "pk".into(), 1, 2);
        let single_json = serde_json::to_value(&single)?;
        assert_eq!(single_json["key"], "id");
        assert_eq!(single_json["key_type"], "int4");
        assert!(single_json.get("keys").is_none());
        assert!(single_json.get("key_types").is_none());
        assert_eq!(single.key_names(), vec!["id"]);
        assert_eq!(single.key_types(), vec!["int4"]);

        let composite = Upsert::new(
            vec!["tenant_id".into(), "order_id".into()],
            vec!["int4".into(), "uuid".into()],
            "pk_comp".into(),
            10,
            20,
        );
        let comp_json = serde_json::to_value(&composite)?;
        assert!(comp_json.get("key").is_none());
        assert!(comp_json.get("key_type").is_none());
        assert_eq!(comp_json["keys"], json!(["tenant_id", "order_id"]));
        assert_eq!(comp_json["key_types"], json!(["int4", "uuid"]));
        assert_eq!(composite.key_names(), vec!["tenant_id", "order_id"]);
        assert_eq!(composite.key_types(), vec!["int4", "uuid"]);
        assert_eq!(serde_json::from_value::<Upsert>(comp_json)?, composite);

        // UUID canonicalization (hyphenated/unhyphenated/case equivalence).
        let mut uuids = Table::new(&["k", "v"])?;
        uuids.push_row(&["550E8400-E29B-41D4-A716-446655440000", "a"])?;
        assert!(check_key_values(&uuids, &["k"], &["uuid"], &[-1]).is_ok());
        uuids.push_row(&["550e8400e29b41d4a716446655440000", "b"])?;
        assert!(check_key_values(&uuids, &["k"], &["uuid"], &[-1]).is_err());
        let mut bad_uuid = Table::new(&["k", "v"])?;
        bad_uuid.push_row(&["550e8400-e29b41d4-a716-446655440000", "a"])?;
        assert!(check_key_values(&bad_uuid, &["k"], &["uuid"], &[-1]).is_err());

        // text / varchar(N) / bpchar(N) rules.
        let mut varchars = Table::new(&["k", "v"])?;
        varchars.push_row(&["abc", "1"])?;
        assert!(check_key_values(&varchars, &["k"], &["varchar"], &[7]).is_ok());
        varchars.push_row(&["abcd", "2"])?;
        assert!(check_key_values(&varchars, &["k"], &["varchar"], &[7]).is_err());

        let mut bpchars = Table::new(&["k", "v"])?;
        bpchars.push_row(&["abc", "1"])?;
        bpchars.push_row(&["abc   ", "2"])?;
        assert!(check_key_values(&bpchars, &["k"], &["bpchar"], &[10]).is_err());
        let mut empty_text = Table::new(&["k", "v"])?;
        empty_text.push_row(&["", "1"])?;
        assert!(check_key_values(&empty_text, &["k"], &["text"], &[-1]).is_err());

        // Date validation including leap years.
        let mut dates = Table::new(&["d", "v"])?;
        dates.push_row(&["2024-02-29", "leap"])?;
        dates.push_row(&["2000-02-29", "century-leap"])?;
        assert!(check_key_values(&dates, &["d"], &["date"], &[-1]).is_ok());
        for bad_date in ["2023-02-29", "1900-02-29", "2024-13-01", "2024-04-31", "0000-01-01", "2024-2-9"] {
            let mut t = Table::new(&["d", "v"])?;
            t.push_row(&[bad_date, "x"])?;
            assert!(
                check_key_values(&t, &["d"], &["date"], &[-1]).is_err(),
                "expected invalid date {bad_date}"
            );
        }

        // Composite tuple uniqueness: (1, "a,b") vs (1, "a") must not collide,
        // and duplicate ("01", "2024-02-29") vs ("1", "2024-02-29") must be caught.
        let mut comp = Table::new(&["id", "dt", "code", "val"])?;
        comp.push_row(&["01", "2024-02-29", "a,b", "v1"])?;
        comp.push_row(&["01", "2024-02-29", "a", "v2"])?;
        comp.push_row(&["02", "2024-02-29", "a,b", "v3"])?;
        assert!(
            check_key_values(&comp, &["id", "dt", "code"], &["int4", "date", "text"], &[-1, -1, -1])
                .is_ok()
        );
        comp.push_row(&["1", "2024-02-29", "a,b", "dup"])?;
        assert!(
            check_key_values(&comp, &["id", "dt", "code"], &["int4", "date", "text"], &[-1, -1, -1])
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn strict_policy_rejects_mutations_ambiguous_names_and_unsupported_settings() {
        let graph = json!({
            "version": 2, "name": "Database publish",
            "steps": [
                {"component":"dbInput", "values":["source", "SELECT id FROM public.orders;", "1000"], "key":"read"},
                {"component":"dbOutput", "values":["publisher", "public.out_orders", "Append rows", "500", "Show error"], "key":"write"}
            ],
            "links": [{"from":"read", "to":"write"}]
        });
        let validate =
            |value: &serde_json::Value| policy::validate(&serde_json::to_vec(value).unwrap());
        assert!(validate(&graph).is_ok());
        for (step, field, bad) in [
            (0, 0, "PUBLISHER"),
            (0, 1, "DELETE FROM orders"),
            (0, 1, "SELECT * FROM orders; COMMIT"),
            (0, 1, "SELECT * FROM orders --"),
            (0, 2, "100001"),
            (1, 1, "pipecraft.receipts"),
            (1, 1, "pg_catalog.pg_class"),
            (1, 1, "target; DROP TABLE orders"),
            (1, 2, "Truncate and insert"),
            (1, 2, "Create table if missing"),
            (1, 3, "0"),
            (1, 4, "Override"),
        ] {
            let mut changed = graph.clone();
            changed["steps"][step]["values"][field] = json!(bad);
            assert!(validate(&changed).is_err(), "{bad}");
        }
        assert!(policy::check_target(&"a".repeat(64)).is_err());
        assert!(policy::source_slice(&[]).is_err());
    }
}
