use pipecraft_core::database::{
    self, build_connection_string, prepare_parameterized_sql, set_open_override,
    validate_table_name, DbConn, DbError, DbParam, DbProfile, DbQueryResult, COMMON_DRIVERS,
};
use pipecraft_core::db_schema::{
    column_type, compare_schema, create_type, DbColumnSpec, TargetColumns,
};
use pipecraft_core::db_schema_history::{sha256_hex_upper, DbSchemaHistory};
use pipecraft_core::engine::run_project;
use pipecraft_core::error::CancelFlag;
use pipecraft_core::finder;
use pipecraft_core::git;
use pipecraft_core::graph::Link;
use pipecraft_core::odbc_ffi::{
    append_utf16_chunk, SQL_NO_TOTAL, SQL_NULL_DATA, SQL_SUCCESS, SQL_SUCCESS_WITH_INFO,
};
use pipecraft_core::project::{Project, Step, COMPONENTS};
use pipecraft_core::table::Table;
use pipecraft_core::workspace::Workspace;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "pipecraft_rust_{}_{}_{}",
            prefix,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct MockDbState {
    source_cols: Vec<(String, DbColumnSpec)>,
    source_rows: Vec<Vec<String>>,
    target_exists: bool,
    target_cols: Vec<(String, DbColumnSpec)>,
    collations: Vec<Vec<String>>,
    executed: Vec<(String, Vec<DbParam>)>,
    committed: usize,
    rolled_back: usize,
    fail_on_insert: bool,
}

struct MockConn {
    state: Arc<Mutex<MockDbState>>,
}

impl DbConn for MockConn {
    fn server_version(&self) -> String {
        "MockDB 16.2".to_string()
    }

    fn list_tables(&mut self, _cancel: &CancelFlag) -> Result<Vec<[String; 3]>, DbError> {
        Ok(vec![
            ["public".into(), "orders".into(), "TABLE".into()],
            ["public".into(), "customers".into(), "VIEW".into()],
        ])
    }

    fn query(
        &mut self,
        sql: &str,
        _params: &[DbParam],
        row_limit: usize,
        _cancel: &CancelFlag,
    ) -> Result<DbQueryResult, DbError> {
        let st = self.state.lock().unwrap();
        if sql.contains("to_regclass") && sql.starts_with("SELECT CASE") {
            return Ok(DbQueryResult {
                columns: vec!["missing".into()],
                specs: vec![DbColumnSpec::new("INTEGER", 0, 0, 0, Some(false))],
                rows: vec![vec![if st.target_exists { "0" } else { "1" }.into()]],
            });
        }
        if sql.contains("pg_catalog.pg_attribute") || sql.contains("sys.columns") {
            return Ok(DbQueryResult {
                columns: vec!["c0".into(), "c1".into(), "c2".into(), "c3".into()],
                specs: vec![
                    DbColumnSpec::new("VARCHAR", 128, 0, 0, Some(false));
                    4
                ],
                rows: st.collations.clone(),
            });
        }
        if sql.contains("WHERE 1 = 0") {
            if !st.target_exists {
                return Err(DbError {
                    message: "relation does not exist".into(),
                    sql_states: vec!["42P01".into()],
                    native_code: 208,
                });
            }
            return Ok(DbQueryResult {
                columns: st.target_cols.iter().map(|(n, _)| n.clone()).collect(),
                specs: st.target_cols.iter().map(|(_, s)| s.clone()).collect(),
                rows: Vec::new(),
            });
        }
        let rows = st.source_rows.iter().take(row_limit).cloned().collect();
        Ok(DbQueryResult {
            columns: st.source_cols.iter().map(|(n, _)| n.clone()).collect(),
            specs: st.source_cols.iter().map(|(_, s)| s.clone()).collect(),
            rows,
        })
    }

    fn execute(
        &mut self,
        sql: &str,
        params: &[DbParam],
        _cancel: &CancelFlag,
    ) -> Result<usize, DbError> {
        let mut st = self.state.lock().unwrap();
        st.executed.push((sql.to_string(), params.to_vec()));
        if st.fail_on_insert && sql.starts_with("INSERT INTO") {
            return Err(DbError::simple("Simulated constraint failure"));
        }
        if sql.starts_with("CREATE TABLE") {
            st.target_exists = true;
        }
        Ok(1)
    }

    fn begin_transaction(&mut self) -> Result<(), DbError> {
        Ok(())
    }

    fn commit(&mut self) -> Result<(), DbError> {
        self.state.lock().unwrap().committed += 1;
        Ok(())
    }

    fn rollback(&mut self) {
        self.state.lock().unwrap().rolled_back += 1;
    }
}

#[test]
fn sha256_matches_standard_vector() {
    assert_eq!(
        sha256_hex_upper(b"abc"),
        "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
    );
    assert_eq!(
        sha256_hex_upper(b""),
        "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
    );
}

#[test]
fn all_44_components_and_finder_aliases_present() {
    assert_eq!(COMPONENTS.len(), 44);
    let cat = finder::catalog();
    assert_eq!(cat.name_count, 571);
    for id in ["dbConnection", "dbInput", "dbOutput", "dbRow"] {
        assert!(
            COMPONENTS.iter().any(|c| c.id == id),
            "Missing component {}",
            id
        );
    }
    let pg_hits = cat.search("tPostgresqlInput", None, true);
    assert_eq!(pg_hits.first().and_then(|e| e.local).map(|c| c.id), Some("dbInput"));
    let out_hits = cat.search("tPostgresqlOutput", None, true);
    assert_eq!(out_hits.first().and_then(|e| e.local).map(|c| c.id), Some("dbOutput"));
}

#[test]
fn dpapi_profile_roundtrip_and_validation() {
    let tmp = TempDir::new("db_profile");
    let ws = Workspace::open(&tmp.0).unwrap();

    let mut p = DbProfile {
        name: "warehouse".into(),
        provider: "PostgreSQL".into(),
        host: "db.local".into(),
        port: "5432".into(),
        database: "sales".into(),
        username: "etl".into(),
        plain_password: "s3cr3t!Password".into(),
        use_tls: true,
        ..Default::default()
    };
    ws.save_connection(&p, false).unwrap();

    // Ensure plaintext password never appears on disk
    let raw = std::fs::read_to_string(ws.connections_dir().join("warehouse.db.json")).unwrap();
    assert!(!raw.contains("s3cr3t!Password"));
    assert!(raw.contains("protectedPassword"));

    let loaded = ws.open_connection("warehouse").unwrap();
    assert_eq!(loaded.plain_password, "s3cr3t!Password");
    assert_eq!(loaded.host, "db.local");
    assert_eq!(ws.list_connections().unwrap(), vec!["warehouse".to_string()]);

    let cs = build_connection_string(&loaded, None).unwrap();
    assert!(cs.contains("MaxVarcharSize=0"));
    assert!(cs.contains("NumericAs=12"));
    assert!(cs.contains("SSLMode=prefer"));

    // Validation errors
    p.port = "70000".into();
    assert!(p.validate().is_err());
    assert!(validate_table_name("public.orders").is_ok());
    assert!(validate_table_name("orders; DROP TABLE x").is_err());

    ws.delete_connection("warehouse").unwrap();
    assert!(ws.list_connections().unwrap().is_empty());
}

#[test]
fn parameterized_sql_binds_columns_safely() {
    let mut t = Table::new(&["Order", "Item]Name", "Status"]).unwrap();
    t.push_row(&["101", "Pen", "Paid"]).unwrap();
    let (sql, indices) = prepare_parameterized_sql(
        "UPDATE orders SET note = '[Status]', status = [Status] WHERE id = [Order] AND label = [Item]]Name]",
        &t,
        false,
    )
    .unwrap();
    assert_eq!(
        sql,
        "UPDATE orders SET note = '[Status]', status = ? WHERE id = ? AND label = ?"
    );
    assert_eq!(indices, vec![2, 0, 1]);
    assert!(prepare_parameterized_sql("UPDATE orders SET x = [Order", &t, false).is_err());
}

#[test]
fn schema_compare_create_types_and_legacy_db_output_default() {
    let mut target = TargetColumns::new("PostgreSQL");
    target
        .insert("code", DbColumnSpec::new("VARCHAR", 10, 0, 0, Some(true)))
        .unwrap();
    target
        .insert("amount", DbColumnSpec::new("DECIMAL", 0, 10, 2, Some(false)))
        .unwrap();

    let headers = vec!["code".into(), "amount".into()];
    let cols = vec![
        Some(DbColumnSpec::new("VARCHAR", 40, 0, 0, Some(true))),
        Some(DbColumnSpec::new("DECIMAL", 0, 8, 2, Some(false))),
    ];

    let err_report =
        compare_schema("PostgreSQL", "public.orders", &headers, &cols, Some(&target), "Show error")
            .unwrap();
    assert!(err_report.error().unwrap().contains("Target too narrow"));
    assert_eq!(err_report.columns[1].action, "Wider target");

    let ov_report =
        compare_schema("PostgreSQL", "public.orders", &headers, &cols, Some(&target), "Override")
            .unwrap();
    assert!(ov_report.error().is_none());
    assert_eq!(ov_report.columns[0].action, "Widen on run");
    assert_eq!(ov_report.columns[0].alter.as_deref(), Some("TYPE VARCHAR(40)"));

    assert_eq!(
        create_type("PostgreSQL", Some(&DbColumnSpec::new("NVARCHAR", 50, 0, 0, None))),
        "VARCHAR(50)"
    );
    assert_eq!(
        create_type("SQL Server", Some(&DbColumnSpec::new("BOOLEAN", 0, 0, 0, None))),
        "BIT"
    );

    // Older 4-value dbOutput JSON must default to "Show error"
    let legacy_json = br#"{
        "version": 2,
        "name": "Legacy",
        "steps": [
            {"component": "sample", "values": [], "key": "a", "x": 10, "y": 10},
            {"component": "dbOutput", "values": ["conn", "orders", "Append rows", "500"], "key": "b", "x": 200, "y": 10}
        ],
        "links": [{"from": "a", "to": "b", "port": 0, "reject": false}]
    }"#;
    let parsed = Project::deserialize(legacy_json).unwrap();
    assert_eq!(parsed.steps[1].values.len(), 5);
    assert_eq!(parsed.steps[1].values[4], "Show error");
}

static MOCK_DB_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn db_pipeline_schema_tracking_widening_and_history() {
    let _mock_guard = MOCK_DB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new("db_pipeline");
    let ws = Workspace::open(&tmp.0).unwrap();
    let profile = DbProfile {
        name: "pg".into(),
        provider: "PostgreSQL".into(),
        host: "localhost".into(),
        port: "5432".into(),
        database: "test".into(),
        ..Default::default()
    };
    ws.save_connection(&profile, false).unwrap();

    let state = Arc::new(Mutex::new(MockDbState {
        source_cols: vec![
            ("code".into(), DbColumnSpec::new("VARCHAR", 10, 0, 0, Some(true))),
            ("qty".into(), DbColumnSpec::new("INTEGER", 0, 0, 0, Some(true))),
        ],
        source_rows: vec![vec!["ABC".into(), "".into()]],
        target_exists: true,
        target_cols: vec![
            ("code".into(), DbColumnSpec::new("VARCHAR", 10, 0, 0, Some(true))),
            ("qty".into(), DbColumnSpec::new("INTEGER", 0, 0, 0, Some(true))),
        ],
        collations: vec![vec![
            "code".into(),
            "pg_catalog".into(),
            "default".into(),
            "10".into(),
        ]],
        ..Default::default()
    }));

    let state_hook = state.clone();
    set_open_override(Some(Box::new(move |_| {
        Ok(Box::new(MockConn {
            state: state_hook.clone(),
        }))
    })));

    let cancel = CancelFlag::new();

    // 1) Initial run succeeds and writes local schema history; blank integer becomes SQL NULL.
    let s1 = Step::new("dbInput", &["pg", "SELECT code, qty FROM src", "100"]);
    let s2 = Step::new("map", &["code = [code]\nqty = [qty]"]);
    let s3 = Step::new("dbOutput", &["pg", "public.dst", "Append rows", "500", "Show error"]);
    let mut proj = Project {
        version: 2,
        name: "SchemaFlow".into(),
        steps: vec![s1.clone(), s2.clone(), s3.clone()],
        links: vec![
            Link::new(&s1.key, &s2.key, 0, false),
            Link::new(&s2.key, &s3.key, 0, false),
        ],
        context: None,
    };

    let res = run_project(&ws, &proj, true, &cancel);
    assert!(res.error.is_none(), "Unexpected error: {:?}", res.error);
    assert_eq!(res.db_writes.len(), 1);
    {
        let st = state.lock().unwrap();
        assert_eq!(st.committed, 1);
        let insert = st.executed.iter().find(|(sql, _)| sql.starts_with("INSERT INTO")).unwrap();
        assert!(insert.1.is_empty(), "PostgreSQL bulk insert should use 0 bound params");
        assert!(insert.0.contains("NULL"), "Blank native scalar must serialize as NULL: {}", insert.0);
    }

    // 2) Source grows from VARCHAR(10) to VARCHAR(40): Show error must stop BEFORE writing!
    state.lock().unwrap().source_cols[0].1 = DbColumnSpec::new("VARCHAR", 40, 0, 0, Some(true));
    let res2 = run_project(&ws, &proj, false, &cancel);
    assert!(res2.error.as_deref().unwrap().contains("Target too narrow"));
    assert!(res2.frames[2].as_ref().unwrap().schema.is_some());

    // 3) Switch to Override: Preview proposes "Widen on run", Run widens with LOCK + ALTER COLLATE + INSERT.
    proj.steps[2].values[4] = "Override".into();
    let res3 = run_project(&ws, &proj, false, &cancel);
    assert!(res3.error.is_none());
    assert_eq!(
        res3.frames[2].as_ref().unwrap().schema.as_ref().unwrap().columns[0].action,
        "Widen on run"
    );

    let res4 = run_project(&ws, &proj, true, &cancel);
    assert!(res4.error.is_none(), "Unexpected error: {:?}", res4.error);
    {
        let st = state.lock().unwrap();
        assert!(st.executed.iter().any(|(sql, _)| sql.contains("LOCK TABLE")));
        assert!(st.executed.iter().any(|(sql, _)| {
            sql.contains("ALTER TABLE \"public\".\"dst\" ALTER COLUMN \"code\" TYPE VARCHAR(40) COLLATE \"pg_catalog\".\"default\"")
        }));
    }

    // 4) DB Connection & DB Row preview vs run
    let conn_tbl = database::execute_connection(&ws, "pg", "List tables", &cancel).unwrap();
    assert_eq!(conn_tbl.row_count(), 2);

    let mut row_tbl = Table::new(&["code"]).unwrap();
    row_tbl.push_row(&["X1"]).unwrap();
    let before_exec = state.lock().unwrap().executed.len();
    database::execute_row(&ws, "pg", "DELETE FROM t WHERE c = [code]", "Run per row", &row_tbl, false, &cancel).unwrap();
    assert_eq!(state.lock().unwrap().executed.len(), before_exec);
    database::execute_row(&ws, "pg", "DELETE FROM t WHERE c = [code]", "Run per row", &row_tbl, true, &cancel).unwrap();
    assert_eq!(state.lock().unwrap().executed.len(), before_exec + 1);

    set_open_override(None);
}

#[test]
fn contexts_and_workspace_git_workflow() {
    let tmp = TempDir::new("repo_git");
    let ws = Workspace::open(&tmp.0).unwrap();

    // Reusable contexts
    ws.save_context("Prod", "env=prod\nregion=North", false).unwrap();
    assert_eq!(ws.list_contexts().unwrap(), vec!["Prod".to_string()]);
    assert!(ws.open_context("Prod").unwrap().contains("env=prod"));
    ws.delete_context("Prod").unwrap();
    assert!(ws.list_contexts().unwrap().is_empty());

    // Skip live git checks only if git is absent on the machine
    if git::find_git().is_none() {
        return;
    }

    let cancel = CancelFlag::new();
    assert!(git::validate_branch("feature/sales-1").is_ok());
    assert!(git::validate_branch("../bad").is_err());
    assert!(git::validate_remote_url("https://github.com/user/repo.git").is_ok());
    assert!(git::validate_remote_url("-evil").is_err());

    let remote_tmp = TempDir::new("git_bare_remote");
    git::run_git(&remote_tmp.0, &cancel, &["init", "--bare"]).unwrap();
    let remote_path = remote_tmp.0.to_string_lossy().into_owned();

    git::initialize(&ws, "main", &remote_path, &cancel).unwrap();
    assert!(git::is_repository(&ws.root));

    // Save a project + secret connection + export output; .gitignore must hide Connections/ & Output/
    let proj = Project::example();
    ws.save_project(&proj, true).unwrap();
    let db = DbProfile {
        name: "secret".into(),
        provider: "PostgreSQL".into(),
        host: "localhost".into(),
        plain_password: "pw".into(),
        ..Default::default()
    };
    ws.save_connection(&db, true).unwrap();
    std::fs::write(ws.output_dir().join("ignored.csv"), "a\n1\n").unwrap();

    let status = git::inspect(&ws, &cancel).unwrap();
    assert!(status.initialized);
    assert_eq!(status.branch, "main");
    assert!(status.changes.iter().any(|c| c.path.contains("Regional sales.flow.json")));
    assert!(!status.changes.iter().any(|c| c.path.contains("Connections")));
    assert!(!status.changes.iter().any(|c| c.path.contains("Output")));

    git::commit_all(&ws, "Initial job", Some("Tester"), Some("test@example.com"), &cancel).unwrap();
    git::push(&ws, &cancel).unwrap();

    let after = git::inspect(&ws, &cancel).unwrap();
    assert!(after.changes.is_empty());
    assert_eq!(after.history.len(), 1);
    assert_eq!(after.history[0].message, "Initial job");

    git::switch_or_create_branch(&ws, "feature/test", true, &cancel).unwrap();
    let on_branch = git::inspect(&ws, &cancel).unwrap();
    assert_eq!(on_branch.branch, "feature/test");
    assert!(on_branch.branches.contains(&"main".to_string()));
}

#[test]
fn realtime_progress_events_stream_task_by_task() {
    use pipecraft_core::engine::{run_project_with_progress, RunEvent};

    let tmp = TempDir::new("rt_progress");
    let ws = Workspace::open(&tmp.0).unwrap();
    let proj = Project::branching_example();
    let cancel = CancelFlag::new();

    let mut started = Vec::new();
    let mut finished = Vec::new();
    let res = run_project_with_progress(&ws, &proj, false, &cancel, |ev| match ev {
        RunEvent::StepStarted { step_index } => started.push(step_index),
        RunEvent::StepFinished {
            step_index,
            frame,
            rejected,
            ..
        } => finished.push((
            step_index,
            frame.total_rows,
            rejected.map(|r| r.total_rows),
        )),
        _ => {}
    });

    assert!(res.error.is_none(), "Unexpected error: {:?}", res.error);
    assert_eq!(started.len(), proj.steps.len());
    assert_eq!(finished.len(), proj.steps.len());
    // Source step produces 12 sample rows; Filter splits Paid (9) + Reject (3)
    assert_eq!(finished[0].1, 12);
    let filter_ev = finished
        .iter()
        .find(|(idx, _, _)| proj.steps[*idx].id == "filter")
        .expect("filter finished event");
    assert_eq!(filter_ev.1, 9);
    assert_eq!(filter_ev.2, Some(3));
}

#[test]
fn db_output_uses_multi_row_batched_inserts_within_provider_limits() {
    let _mock_guard = MOCK_DB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new("db_batch");
    let ws = Workspace::open(&tmp.0).unwrap();

    // Verify provider and driver batch limits (including psqlODBC ParameterDescription safety).
    assert_eq!(database::effective_insert_batch_size("PostgreSQL", 17, 500), 117);
    assert_eq!(database::effective_insert_batch_size("PostgreSQL", 34, 500), 58);
    assert_eq!(database::effective_insert_batch_size("PostgreSQL", 2, 500), 500);
    assert_eq!(database::effective_insert_batch_size("PostgreSQL", 1, 5000), 1000);
    assert_eq!(database::effective_insert_batch_size("MySQL", 17, 500), 235);
    assert_eq!(database::effective_insert_batch_size("MySQL", 34, 500), 117);
    assert_eq!(database::effective_insert_batch_size("SQL Server", 17, 500), 117);
    assert_eq!(database::effective_insert_batch_size("ODBC", 17, 500), 1);

    let profile = DbProfile {
        name: "pg_batch".into(),
        provider: "PostgreSQL".into(),
        host: "localhost".into(),
        port: "5432".into(),
        database: "app".into(),
        username: "u".into(),
        plain_password: "p".into(),
        ..Default::default()
    };
    ws.save_connection(&profile, true).unwrap();

    let mut source_rows = Vec::with_capacity(1250);
    for i in 0..1250 {
        source_rows.push(vec![format!("C{}", i), format!("{}", i)]);
    }
    let state = Arc::new(Mutex::new(MockDbState {
        source_cols: vec![
            ("code".into(), DbColumnSpec::new("VARCHAR", 20, 0, 0, Some(true))),
            ("qty".into(), DbColumnSpec::new("INTEGER", 10, 0, 0, Some(true))),
        ],
        target_exists: true,
        target_cols: vec![
            ("code".into(), DbColumnSpec::new("VARCHAR", 20, 0, 0, Some(true))),
            ("qty".into(), DbColumnSpec::new("INTEGER", 10, 0, 0, Some(true))),
        ],
        source_rows,
        ..Default::default()
    }));

    let state_hook = state.clone();
    set_open_override(Some(Box::new(move |_| {
        Ok(Box::new(MockConn {
            state: state_hook.clone(),
        }))
    })));

    let cancel = CancelFlag::new();
    let s1 = Step::new("dbInput", &["pg_batch", "SELECT code, qty FROM src", "5000"]);
    let s2 = Step::new("dbOutput", &["pg_batch", "public.dst", "Append rows", "500", "Show error"]);
    let proj = Project {
        version: 2,
        name: "BatchFlow".into(),
        steps: vec![s1.clone(), s2.clone()],
        links: vec![Link::new(&s1.key, &s2.key, 0, false)],
        context: None,
    };

    let res = run_project(&ws, &proj, true, &cancel);
    set_open_override(None);

    assert!(res.error.is_none(), "Unexpected error: {:?}", res.error);
    let st = state.lock().unwrap();
    let inserts: Vec<_> = st
        .executed
        .iter()
        .filter(|(sql, _)| sql.starts_with("INSERT INTO"))
        .collect();
    // 1,250 rows on PostgreSQL with batch_size=500 -> exactly 3 0-param multi-row INSERTs (500 + 500 + 250)!
    assert_eq!(inserts.len(), 3, "Expected 3 batched INSERTs, got {}", inserts.len());
    assert!(inserts.iter().all(|(_, p)| p.is_empty()), "PostgreSQL fast path must bind 0 params");
    assert_eq!(inserts[0].0.matches("), (").count() + 1, 500);
    assert_eq!(inserts[1].0.matches("), (").count() + 1, 500);
    assert_eq!(inserts[2].0.matches("), (").count() + 1, 250);
    assert!(inserts[0].0.contains("('C0', '0')"));
    assert!(inserts[2].0.contains("('C1249', '1249')"));
}

#[test]
fn pg_literal_escaping_is_safe_for_all_inputs() {
    let cases = [
        ("", true, "NULL"),
        ("", false, "''"),
        ("hello", false, "'hello'"),
        ("O'Reilly", false, "'O''Reilly'"),
        ("'); DROP TABLE x; --", false, "'''); DROP TABLE x; --'"),
        (r"C:\new\test", false, r"E'C:\\new\\test'"),
        (r"\'", false, r"E'\\'''"),
        ("a\r\nb", false, r"E'a\r\nb'"),
        ("what? $1 $$", false, "'what? $1 $$'"),
        ("កម្ពុជា 日本語 🚀", false, "'កម្ពុជា 日本語 🚀'"),
    ];
    for (input, is_null, expected) in cases {
        let mut out = String::new();
        database::format_pg_literal(&mut out, input, is_null).unwrap();
        assert_eq!(out, expected, "Input: {:?}", input);
    }
    let mut bad = String::new();
    assert!(database::format_pg_literal(&mut bad, "a\0b", false).is_err());
}

#[test]
fn pg_literal_batch_respects_1mb_size_cap() {
    let _mock_guard = MOCK_DB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new("db_pg_cap");
    let ws = Workspace::open(&tmp.0).unwrap();
    let profile = DbProfile {
        name: "pg_cap".into(),
        provider: "PostgreSQL".into(),
        host: "localhost".into(),
        port: "5432".into(),
        database: "app".into(),
        username: "u".into(),
        plain_password: "p".into(),
        ..Default::default()
    };
    ws.save_connection(&profile, true).unwrap();

    // 10 rows × ~250 KB each = ~2.5 MB -> must split across multiple batches despite batch_size=500.
    let big = "x".repeat(250_000);
    let source_rows: Vec<Vec<String>> = (0..10).map(|_| vec![big.clone()]).collect();
    let state = Arc::new(Mutex::new(MockDbState {
        source_cols: vec![("payload".into(), DbColumnSpec::new("TEXT", 0, 0, 0, Some(true)))],
        target_exists: true,
        target_cols: vec![("payload".into(), DbColumnSpec::new("TEXT", 0, 0, 0, Some(true)))],
        source_rows,
        ..Default::default()
    }));
    let state_hook = state.clone();
    set_open_override(Some(Box::new(move |_| {
        Ok(Box::new(MockConn {
            state: state_hook.clone(),
        }))
    })));
    let cancel = CancelFlag::new();
    let s1 = Step::new("dbInput", &["pg_cap", "SELECT payload FROM src", "100"]);
    let s2 = Step::new("dbOutput", &["pg_cap", "public.dst", "Append rows", "500", "Show error"]);
    let proj = Project {
        version: 2,
        name: "BigCap".into(),
        steps: vec![s1.clone(), s2.clone()],
        links: vec![Link::new(&s1.key, &s2.key, 0, false)],
        context: None,
    };
    let res = run_project(&ws, &proj, true, &cancel);
    set_open_override(None);
    assert!(res.error.is_none(), "Unexpected error: {:?}", res.error);
    let st = state.lock().unwrap();
    let inserts: Vec<_> = st
        .executed
        .iter()
        .filter(|(sql, _)| sql.starts_with("INSERT INTO"))
        .collect();
    assert_eq!(inserts.len(), 3, "Expected 3 size-capped batches (4+4+2), got {}", inserts.len());
}

#[test]
fn map_columns_casts_types_and_updates_schema_specs() {
    use pipecraft_core::extra;
    let cancel = CancelFlag::new();
    let mut tbl = Table::new(&["code_int", "id_num", "amt", "raw_date", "dmy_date", "flag"]).unwrap();
    tbl.set_column_spec(1, Some(DbColumnSpec::new("INTEGER", 10, 10, 0, Some(true))));
    tbl.set_column_spec(3, Some(DbColumnSpec::new("DATE", 10, 0, 0, Some(true))));
    tbl.push_row(&[" 42 ", "7", "12.345", "2026-12-26", "26/12/2026", "yes"]).unwrap();
    tbl.push_row(&["", "0", "", "2026-02-28 14:30:00", "28/02/2026", ""]).unwrap();

    let script = "\
qty = int([code_int])
big_id = bigint([id_num])
id_text = text([id_num])
price = decimal([amt], 2)
dt_iso = date([dmy_date], 'DD/MM/YYYY')
dt_str = string([raw_date])
dt_fmt = formatdate([raw_date], 'DD/MM/YYYY')
ok = bool([flag])
cast_qty = cast([code_int], 'int')";

    let out = extra::exec_map(&tbl, script, &cancel).unwrap();
    assert_eq!(out.cell(0, 0), "42");
    assert_eq!(out.cell(1, 0), ""); // blank stays empty -> SQL NULL for native INTEGER
    assert_eq!(out.cell(0, 1), "7");
    assert_eq!(out.cell(0, 2), "7");
    assert_eq!(out.cell(0, 3), "12.35");
    assert_eq!(out.cell(0, 4), "2026-12-26");
    assert_eq!(out.cell(1, 4), "2026-02-28");
    assert_eq!(out.cell(0, 5), "2026-12-26");
    assert_eq!(out.cell(0, 6), "26/12/2026");
    assert_eq!(out.cell(1, 6), "28/02/2026");
    assert_eq!(out.cell(0, 7), "true");
    assert_eq!(out.cell(1, 7), "");
    assert_eq!(out.cell(0, 8), "42");

    // Verify DB schema metadata propagated for DB Output
    assert_eq!(out.column_spec(0).unwrap().col_type, "INTEGER");
    assert_eq!(out.column_spec(1).unwrap().col_type, "BIGINT");
    assert!(out.column_spec(2).is_none()); // text/string compatible with TEXT & VARCHAR(n)
    assert_eq!(out.column_spec(3).unwrap().col_type, "DECIMAL");
    assert_eq!(out.column_spec(4).unwrap().col_type, "DATE");
    assert!(out.column_spec(5).is_none());
    assert!(out.column_spec(6).is_none());
    assert_eq!(out.column_spec(7).unwrap().col_type, "BOOLEAN");
    assert_eq!(out.column_spec(8).unwrap().col_type, "INTEGER");

    // Invalid casts fail with clear errors
    let mut bad = Table::new(&["v"]).unwrap();
    bad.push_row(&["12.5"]).unwrap();
    assert!(extra::exec_map(&bad, "x = int([v])", &cancel).is_err());
    let mut bad_date = Table::new(&["d"]).unwrap();
    bad_date.push_row(&["01/02/2026"]).unwrap();
    assert!(extra::exec_map(&bad_date, "x = date([d])", &cancel).is_err());
    assert!(extra::exec_map(&bad_date, "x = cast([d], 'bogus')", &cancel).is_err());
}

#[test]
fn unicode_odbc_drivers_connection_strings_and_bom() {
    // Multibyte Unicode ODBC driver / DSN names must never panic on byte-index slicing.
    for (driver, expected_prefix) in [
        ("日本語", "Driver={日本語}"),
        ("កម្ពុជា", "Driver={កម្ពុជា}"),
        ("DSN=日本語", "DSN=日本語"),
        ("dsn=café", "DSN=café"),
    ] {
        let p = DbProfile {
            name: "odbc_u".into(),
            provider: "ODBC".into(),
            driver: driver.into(),
            host: String::new(),
            ..Default::default()
        };
        let cs = build_connection_string(&p, None).unwrap();
        assert!(
            cs.starts_with(expected_prefix),
            "Expected '{}' to start with '{}'",
            cs,
            expected_prefix
        );
    }

    // ANSI drivers must not be in default fallback/common lists.
    assert!(!COMMON_DRIVERS.iter().any(|d| d.contains("ANSI")));
    assert!(COMMON_DRIVERS.contains(&"MySQL ODBC 9.3 Unicode Driver"));
    assert!(COMMON_DRIVERS.contains(&"MariaDB ODBC 3.2 Driver"));

    // MySQL defaults to a Unicode driver and CHARSET=utf8mb4, while user extra params win.
    let mut mysql = DbProfile {
        name: "my".into(),
        provider: "MySQL".into(),
        host: "db.local".into(),
        port: "3306".into(),
        database: "shop".into(),
        plain_password: " a=b[c] ".into(),
        ..Default::default()
    };
    let my_cs = build_connection_string(&mysql, None).unwrap();
    assert!(my_cs.contains("Driver={MySQL ODBC 9.3 Unicode Driver}"));
    assert!(my_cs.contains("CHARSET=utf8mb4"));
    assert!(my_cs.contains("Pwd={ a=b[c] }"));

    mysql.extra = "CHARSET=utf8mb3".into();
    let my_override = build_connection_string(&mysql, None).unwrap();
    assert!(my_override.contains("CHARSET=utf8mb3"));
    assert!(!my_override.contains("CHARSET=utf8mb4"));

    // SQL Server resolves default driver before deciding Encrypt / TrustServerCertificate.
    let mssql = DbProfile {
        name: "ms".into(),
        provider: "SQL Server".into(),
        host: "sql.local".into(),
        port: "1433".into(),
        database: "app".into(),
        plain_password: "\u{00A0}pw".into(),
        use_tls: true,
        ..Default::default()
    };
    let ms_cs = build_connection_string(&mssql, None).unwrap();
    assert!(ms_cs.contains("Driver={ODBC Driver 18 for SQL Server}"));
    assert!(ms_cs.contains("Encrypt=yes"));
    assert!(ms_cs.contains("TrustServerCertificate=yes"));
    assert!(ms_cs.contains("Pwd={\u{00A0}pw}"));

    // DbProfile::deserialize strips an optional UTF-8 BOM.
    let serialized = mssql.serialize().unwrap();
    let mut with_bom = b"\xEF\xBB\xBF".to_vec();
    with_bom.extend_from_slice(&serialized);
    let parsed = DbProfile::deserialize(&with_bom).unwrap();
    assert_eq!(parsed.name, "ms");
    assert_eq!(parsed.provider, "SQL Server");
}

#[test]
fn unicode_table_name_validation() {
    for valid in [
        "public.注文",
        "dbo.données",
        "ការបញ្ជាទិញ",
        "клиенты",
        "café",
        "_تقرير",
        "schema_1.données-2026$1",
        "日本語.顧客",
    ] {
        assert!(
            validate_table_name(valid).is_ok(),
            "Expected '{}' to be accepted",
            valid
        );
    }

    let long_part = "あ".repeat(129);
    for invalid in [
        "",
        "orders; DROP TABLE x",
        "public.a'b",
        "public.\"x\"",
        "public.[x]",
        "public.`x`",
        "public.a b",
        "public.\torders",
        "\u{FEFF}orders",
        "a.b.c",
        "123orders",
        "public.a\u{0007}b",
        long_part.as_str(),
    ] {
        assert!(
            validate_table_name(invalid).is_err(),
            "Expected '{}' to be rejected",
            invalid
        );
    }
}

#[test]
fn unicode_schema_metadata_create_types_and_compare() {
    // SQL Server NVARCHAR(MAX)/VARCHAR(MAX) with raw_size == Some(0) or > max bounded width
    let nv_max = DbColumnSpec::from_metadata("NVARCHAR", Some(0), 0, 0, Some(true), "SQL Server");
    assert_eq!(nv_max.size, -1);
    assert_eq!(nv_max.display(), "NVARCHAR(MAX)");

    let v_max = DbColumnSpec::from_metadata("VARCHAR", Some(0), 0, 0, Some(true), "SQL Server");
    assert_eq!(v_max.size, -1);
    assert_eq!(v_max.display(), "VARCHAR(MAX)");

    assert_eq!(
        DbColumnSpec::from_metadata("NVARCHAR", Some(4000), 0, 0, Some(true), "SQL Server").size,
        4000
    );
    assert_eq!(
        DbColumnSpec::from_metadata("NVARCHAR", Some(4001), 0, 0, Some(true), "SQL Server").size,
        -1
    );
    assert_eq!(
        DbColumnSpec::from_metadata("VARCHAR", Some(8000), 0, 0, Some(true), "SQL Server").size,
        8000
    );
    assert_eq!(
        DbColumnSpec::from_metadata("VARCHAR", Some(8001), 0, 0, Some(true), "SQL Server").size,
        -1
    );

    // Additional text type normalizations
    let sysname = DbColumnSpec::from_metadata("sysname", Some(0), 0, 0, Some(false), "SQL Server");
    assert_eq!(sysname.col_type, "NVARCHAR");
    assert_eq!(sysname.size, 128);
    assert_eq!(
        DbColumnSpec::from_metadata("LONGTEXT", Some(0), 0, 0, Some(true), "MySQL").col_type,
        "TEXT"
    );
    assert_eq!(
        DbColumnSpec::from_metadata("MEDIUMTEXT", Some(0), 0, 0, Some(true), "MySQL").col_type,
        "TEXT"
    );
    assert_eq!(
        DbColumnSpec::from_metadata("TINYTEXT", Some(0), 0, 0, Some(true), "MySQL").col_type,
        "TEXT"
    );
    assert_eq!(
        DbColumnSpec::from_metadata("NCLOB", Some(0), 0, 0, Some(true), "ODBC").col_type,
        "NTEXT"
    );
    let nv2 = DbColumnSpec::from_metadata("NVARCHAR2", Some(60), 0, 0, Some(true), "ODBC");
    assert_eq!(nv2.col_type, "NVARCHAR");
    assert_eq!(nv2.size, 60);

    // Cross-provider create_type promotions
    assert_eq!(
        create_type("SQL Server", Some(&DbColumnSpec::new("VARCHAR", 50, 0, 0, None))),
        "NVARCHAR(50)"
    );
    assert_eq!(
        create_type("SQL Server", Some(&DbColumnSpec::new("CHAR", 10, 0, 0, None))),
        "NCHAR(10)"
    );
    assert_eq!(
        create_type("SQL Server", Some(&DbColumnSpec::new("VARCHAR", 4001, 0, 0, None))),
        "NVARCHAR(MAX)"
    );
    assert_eq!(
        create_type("SQL Server", Some(&DbColumnSpec::new("CHAR", 4001, 0, 0, None))),
        "NVARCHAR(MAX)"
    );
    assert_eq!(column_type("MySQL"), "LONGTEXT");
    assert_eq!(
        create_type("MySQL", Some(&DbColumnSpec::new("NVARCHAR", 50, 0, 0, None))),
        "VARCHAR(50)"
    );
    assert_eq!(
        create_type("MySQL", Some(&DbColumnSpec::new("NCHAR", 10, 0, 0, None))),
        "CHAR(10)"
    );
    assert_eq!(
        create_type("MySQL", Some(&DbColumnSpec::new("VARCHAR", 4001, 0, 0, None))),
        "LONGTEXT"
    );
    assert_eq!(create_type("MySQL", None), "LONGTEXT");

    // SQL Server must reject legacy non-Unicode TEXT for NVARCHAR source, while accepting NTEXT and NVARCHAR(MAX).
    let src_headers = vec!["note".into()];
    let src_cols = vec![Some(DbColumnSpec::new("NVARCHAR", 50, 0, 0, Some(true)))];

    let mut tgt_text = TargetColumns::new("SQL Server");
    tgt_text
        .insert("note", DbColumnSpec::new("TEXT", 0, 0, 0, Some(true)))
        .unwrap();
    let err_rep = compare_schema(
        "SQL Server",
        "dbo.notes",
        &src_headers,
        &src_cols,
        Some(&tgt_text),
        "Show error",
    )
    .unwrap();
    assert!(err_rep.error().unwrap().contains("Type mismatch"));

    for ok_spec in [
        DbColumnSpec::new("NTEXT", 0, 0, 0, Some(true)),
        DbColumnSpec::new("NVARCHAR", -1, 0, 0, Some(true)),
    ] {
        let mut tgt = TargetColumns::new("SQL Server");
        tgt.insert("note", ok_spec).unwrap();
        let rep = compare_schema(
            "SQL Server",
            "dbo.notes",
            &src_headers,
            &src_cols,
            Some(&tgt),
            "Show error",
        )
        .unwrap();
        assert!(rep.error().is_none());
        assert_eq!(rep.columns[0].action, "Stored as text");
    }
}

#[test]
fn unicode_case_matching_and_history_bom() {
    // Case-insensitive Unicode matching for SQL Server / MySQL
    let mut ci = TargetColumns::new("SQL Server");
    ci.insert("Café", DbColumnSpec::new("NVARCHAR", 50, 0, 0, Some(true)))
        .unwrap();
    ci.insert("Кириллица", DbColumnSpec::new("NVARCHAR", 30, 0, 0, Some(true)))
        .unwrap();
    assert!(ci.get("CAFÉ").is_some());
    assert!(ci.get("café").is_some());
    assert!(ci.get("кириллица").is_some());
    assert!(ci
        .insert("café", DbColumnSpec::new("NVARCHAR", 50, 0, 0, Some(true)))
        .is_err());

    // Case-sensitive matching for PostgreSQL
    let mut cs = TargetColumns::new("PostgreSQL");
    cs.insert("Café", DbColumnSpec::new("VARCHAR", 20, 0, 0, Some(true)))
        .unwrap();
    cs.insert("café", DbColumnSpec::new("VARCHAR", 40, 0, 0, Some(true)))
        .unwrap();
    assert_eq!(cs.get("Café").unwrap().size, 20);
    assert_eq!(cs.get("café").unwrap().size, 40);
    assert!(cs.get("CAFÉ").is_none());

    // DbSchemaHistory: Unicode case-insensitivity + UTF-8 BOM on SQL Server
    let tmp = TempDir::new("unicode_history");
    let ws = Workspace::open(&tmp.0).unwrap();
    let ms_profile = DbProfile {
        name: "ms_hist".into(),
        provider: "SQL Server".into(),
        host: "localhost".into(),
        database: "app".into(),
        ..Default::default()
    };
    let step = Step::new("dbOutput", &["ms_hist", "dbo.données", "Append rows", "500", "Show error"]);
    let hist = DbSchemaHistory::load(&ws, &ms_profile, &step).unwrap();
    let mut dummy_rep = compare_schema(
        "SQL Server",
        "dbo.données",
        &["Café".into()],
        &[Some(DbColumnSpec::new("NVARCHAR", 50, 0, 0, Some(true)))],
        None,
        "Show error",
    )
    .unwrap();
    hist.save(
        &["Café".into()],
        &[Some(DbColumnSpec::new("NVARCHAR", 50, 0, 0, Some(true)))],
        &mut dummy_rep,
    );
    assert!(dummy_rep.warning.is_none());

    // Prepend UTF-8 BOM to the saved schema file and reload.
    let schema_dir = ws.connections_dir().join("Schema");
    let saved_file = std::fs::read_dir(&schema_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let raw = std::fs::read(&saved_file).unwrap();
    let mut bom_raw = b"\xEF\xBB\xBF".to_vec();
    bom_raw.extend_from_slice(&raw);
    std::fs::write(&saved_file, &bom_raw).unwrap();

    let reloaded = DbSchemaHistory::load(&ws, &ms_profile, &step).unwrap();
    let mut rep_ci = compare_schema(
        "SQL Server",
        "dbo.données",
        &["CAFÉ".into()],
        &[Some(DbColumnSpec::new("NVARCHAR", 50, 0, 0, Some(true)))],
        Some(&ci),
        "Show error",
    )
    .unwrap();
    reloaded.compare(&mut rep_ci, Some(&ci), "Show error");
    assert!(rep_ci.error().is_none(), "Unexpected error: {:?}", rep_ci.error());
    assert_eq!(rep_ci.columns.len(), 1);
    assert_eq!(rep_ci.columns[0].previous.as_deref(), Some("NVARCHAR(50)"));

    // DbSchemaHistory: PostgreSQL keeps distinct Unicode case columns separate.
    let pg_profile = DbProfile {
        name: "pg_hist".into(),
        provider: "PostgreSQL".into(),
        host: "localhost".into(),
        database: "app".into(),
        ..Default::default()
    };
    let pg_step = Step::new("dbOutput", &["pg_hist", "public.données", "Append rows", "500", "Show error"]);
    let pg_hist = DbSchemaHistory::load(&ws, &pg_profile, &pg_step).unwrap();
    let pg_headers = vec!["Café".into(), "café".into()];
    let pg_specs = vec![
        Some(DbColumnSpec::new("VARCHAR", 20, 0, 0, Some(true))),
        Some(DbColumnSpec::new("VARCHAR", 40, 0, 0, Some(true))),
    ];
    let mut pg_rep =
        compare_schema("PostgreSQL", "public.données", &pg_headers, &pg_specs, Some(&cs), "Show error")
            .unwrap();
    pg_hist.save(&pg_headers, &pg_specs, &mut pg_rep);
    let pg_reloaded = DbSchemaHistory::load(&ws, &pg_profile, &pg_step).unwrap();
    pg_reloaded.compare(&mut pg_rep, Some(&cs), "Show error");
    assert!(pg_rep.error().is_none());
    assert_eq!(pg_rep.columns[0].previous.as_deref(), Some("VARCHAR(20)"));
    assert_eq!(pg_rep.columns[1].previous.as_deref(), Some("VARCHAR(40)"));
}

#[test]
fn odbc_utf16_chunk_reassembles_split_surrogate_and_ignores_stale_tail() {
    // Case 1: Surrogate pair 😀 (0xD83D, 0xDE00) split directly across chunk boundary.
    let mut acc = Vec::new();
    let chunk1 = [b'a' as u16, b'b' as u16, 0xD83D, 0x0000];
    assert!(append_utf16_chunk(&mut acc, &chunk1, 10, SQL_SUCCESS_WITH_INFO));
    let chunk2 = [0xDE00, b'c' as u16, 0x0000, 0x0000];
    assert!(!append_utf16_chunk(&mut acc, &chunk2, 4, SQL_SUCCESS));
    let decoded = String::from_utf16_lossy(&acc);
    assert_eq!(decoded, "ab😀c");
    assert!(!decoded.contains('\u{FFFD}'));

    // Case 2: Driver writes early NUL to avoid splitting a surrogate pair, leaving stale 'X' in tail.
    let mut acc2 = Vec::new();
    let chunk_a = [b'a' as u16, b'b' as u16, 0x0000, b'X' as u16, 0x0000];
    assert!(append_utf16_chunk(&mut acc2, &chunk_a, SQL_NO_TOTAL, SQL_SUCCESS_WITH_INFO));
    let chunk_b = [0xD83D, 0xDE00, b'd' as u16, 0x0000, b'X' as u16];
    // Remaining 6 bytes < buffer 10 bytes => fits completely, no further call even on SQL_SUCCESS_WITH_INFO.
    assert!(!append_utf16_chunk(&mut acc2, &chunk_b, 6, SQL_SUCCESS_WITH_INFO));
    assert_eq!(String::from_utf16_lossy(&acc2), "ab😀d");

    // Case 3: Negative indicators (SQL_NULL_DATA or unexpected negative sentinel) never panic or wrap.
    let mut acc3 = Vec::new();
    assert!(!append_utf16_chunk(&mut acc3, &chunk1, SQL_NULL_DATA, SQL_SUCCESS));
    assert!(!append_utf16_chunk(&mut acc3, &chunk1, -99, SQL_SUCCESS_WITH_INFO));
    assert!(acc3.is_empty());
}
