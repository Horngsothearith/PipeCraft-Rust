use super::*;
use pipecraft_core::{
    engine,
    project::{new_key, Project},
    workspace::Workspace,
};
use serde_json::{json, Value};

const ORDERS: &[u8] = include_bytes!("../../pipecraft-agent/fixtures/orders/project.flow.json");
const CSV: &[u8] = include_bytes!("../../pipecraft-agent/fixtures/orders/expected.csv");

struct TestDir(PathBuf);
impl TestDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("pc-design-{}", new_key()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git_at(root: &Path, args: &[&str]) -> String {
    let out = git::run_git(root, &CancelFlag::new(), args).unwrap();
    assert_eq!(out.exit_code, 0, "{}", out.error);
    out.output
}

#[test]
fn normalized_design_keeps_the_nine_paid_rows_and_discards_annotations() {
    let mut project = Project::deserialize(ORDERS).unwrap();
    project.context = Some("paidStatus=Paid\nlocalSetting=PRIVATE_MARKER\n# PRIVATE_MARKER".into());
    project.name = "PRIVATE_MARKER".into();
    project.steps[0].label = Some("PRIVATE_MARKER".into());
    project.links[0].name = Some("PRIVATE_MARKER".into());
    let design = Design::prepare(&project.serialize().unwrap(), "orders").unwrap();
    assert_eq!(design.runtime, RUNTIME_CSV);
    assert!(!design.json().contains("PRIVATE_MARKER"));
    assert!(!design.json().contains("paidStatus"));
    assert_eq!(design.digest, sha256_hex(design.json().as_bytes()));
    let decoded = Project::deserialize(design.json().as_bytes()).unwrap();
    assert!(decoded.context.is_none());
    assert_eq!(decoded.name, "orders");
    let root = TestDir::new();
    let ws = Workspace::open(&root.0).unwrap();
    let run = engine::run_project(&ws, &decoded, true, &CancelFlag::new());
    assert!(run.error.is_none(), "{:?}", run.error);
    assert_eq!(
        fs::read(ws.output_dir().join("paid-orders.csv")).unwrap(),
        CSV
    );
}

#[test]
fn legacy_sequences_get_repeatable_keys_and_an_agent_compatible_digest() {
    let source = br#"{"version":1,"name":"Flow","steps":[{"component":"sample","values":[]},{"component":"write","values":["out","CSV"]}]}"#;
    let first = Design::prepare(source, "orders").unwrap();
    let second = Design::prepare(source, "orders").unwrap();
    assert_eq!(first.digest, second.digest);
    assert_eq!(first.json(), second.json());
    assert_eq!(
        validate_for_agent(first.json().as_bytes()).unwrap().output,
        "out.csv"
    );
    let project = Project::deserialize(first.json().as_bytes()).unwrap();
    assert_eq!(project.version, 2);
    assert_eq!(project.links.len(), 1);
}

#[test]
fn rejects_embedded_data_unknown_fields_paths_and_sensitive_literals() {
    for bad in ["../escape", "aux", "upperCase", ".git", "a/b", "a\\b", ""] {
        assert!(Design::prepare(ORDERS, bad).is_err());
    }
    let source: Value = serde_json::from_slice(ORDERS).unwrap();
    let mut unknown = source.clone();
    unknown["steps"][0]["row_data"] = json!(["PRIVATE_MARKER"]);
    let mut paste = source.clone();
    paste["steps"][0]["component"] = json!("paste");
    paste["steps"][0]["values"] = json!(["Comma", "id,notes\n1,PRIVATE_MARKER"]);
    let mut secret = source.clone();
    secret["context"] = json!("paidStatus=Paid\napi_key=PRIVATE_MARKER");
    for invalid in [unknown, paste, secret] {
        assert!(Design::prepare(&serde_json::to_vec(&invalid).unwrap(), "orders").is_err());
    }
    for value in [
        r"C:\private\data.csv",
        "/root/data.csv",
        r"\\files\private",
        "Password = PRIVATE_MARKER",
        "PG;PWD=PRIVATE_MARKER",
        "api-key: PRIVATE_MARKER",
        "https://example.org",
        "Bearer PRIVATE_MARKER",
    ] {
        let mut invalid = source.clone();
        invalid["steps"][1]["values"][2] = json!(value);
        let result = Design::prepare(&serde_json::to_vec(&invalid).unwrap(), "orders");
        assert!(result.is_err(), "unexpected export of {value}");
        assert!(!result.err().unwrap().contains("PRIVATE_MARKER"));
    }
}

#[test]
fn validates_production_database_policy_even_if_local_development_accepts_it() {
    let mut source = json!({"version":1, "name":"db", "steps":[
        {"component":"dbInput", "values":["reader","SELECT * FROM source","0"]},
        {"component":"dbOutput", "values":["writer","target","Truncate and insert","100","Override"]}
    ]});
    assert!(Design::prepare(&serde_json::to_vec(&source).unwrap(), "db").is_err());
    source["steps"][1]["values"] = json!(["writer", "target", "Append rows", "100", "Show error"]);
    let design = Design::prepare(&serde_json::to_vec(&source).unwrap(), "db").unwrap();
    assert_eq!(design.runtime, RUNTIME_DB);
    assert_eq!(
        validate_for_agent(design.json().as_bytes())
            .unwrap()
            .db_bindings,
        ["reader", "writer"]
    );
    source["steps"][1]["values"] =
        json!(["writer", "target", "Upsert by key", "100", "Show error", "order_id"]);
    let bytes = serde_json::to_vec(&source).unwrap();
    let design = Design::prepare(&bytes, "db").unwrap();
    let parsed: serde_json::Value = serde_json::from_str(design.json()).unwrap();
    assert_eq!(parsed["steps"][1]["values"], source["steps"][1]["values"]);
    let root = TestDir::new();
    let ws = Workspace::open(&root.0.join("studio")).unwrap();
    let project = pipecraft_core::project::Project::deserialize(&bytes).unwrap();
    let result = pipecraft_core::engine::run_project(&ws, &project, true, &CancelFlag::new());
    assert_eq!(result.failed_index, 1);
    assert!(result.error.unwrap().contains("private PostgreSQL worker"));
    assert!(result.db_writes.is_empty());
    for bundle in [false, true] {
        assert!(Design::for_local_development(&bytes, "db", bundle).is_err());
    }
    source["steps"][1]["values"][5] = json!("id, other");
    let comp_design = Design::prepare(&serde_json::to_vec(&source).unwrap(), "db").unwrap();
    let comp_parsed: serde_json::Value = serde_json::from_str(comp_design.json()).unwrap();
    assert_eq!(comp_parsed["steps"][1]["values"][5], "id, other");
    for bad_key in [
        "id, id",
        "id, ",
        ", id",
        "id, , other",
        "id, public.other",
        "a, b, c, d, e, f, g, h, i",
    ] {
        source["steps"][1]["values"][5] = json!(bad_key);
        assert!(
            Design::prepare(&serde_json::to_vec(&source).unwrap(), "db").is_err(),
            "expected key rejection for {bad_key:?}"
        );
    }
}

#[test]
fn private_checkout_gets_one_unstaged_design_and_preserves_existing_work() {
    if git::find_git().is_none() {
        return;
    }
    let root = TestDir::new();
    let ws = Workspace::open(&root.0.join("studio")).unwrap();
    for dir in [ws.input_dir(), ws.connections_dir(), ws.contexts_dir()] {
        fs::write(dir.join("private"), b"PRIVATE_MARKER").unwrap();
    }
    let checkout = root.0.join("private designs");
    fs::create_dir(&checkout).unwrap();
    let design = Design::prepare(ORDERS, "orders").unwrap();
    assert!(design.export(&ws.root, &checkout, false).is_err());
    git_at(&checkout, &["init", "--quiet"]);
    let written = design.export(&ws.root, &checkout, false).unwrap();
    assert_eq!(written, checkout.join("designs/orders/project.flow.json"));
    assert_eq!(fs::read_to_string(&written).unwrap(), design.json());
    assert_eq!(
        git_at(
            &checkout,
            &["status", "--porcelain", "--untracked-files=all"]
        )
        .trim(),
        "?? designs/orders/project.flow.json"
    );
    assert!(!ws.root.join(".publish").exists());
    assert_eq!(design.export(&ws.root, &checkout, false).unwrap(), written);
    fs::write(&written, b"work in progress").unwrap();
    assert!(design.export(&ws.root, &checkout, false).is_err());
    assert_eq!(fs::read(&written).unwrap(), b"work in progress");
    assert!(design.export(&ws.root, &checkout, true).is_ok());
    git_at(&ws.root, &["init", "--quiet"]);
    assert!(design.export(&ws.root, &ws.root, true).is_err());
    assert!(design
        .export(&checkout.join("designs"), &checkout, true)
        .is_err());
    git_at(&checkout.join("designs"), &["init", "--quiet"]);
    assert!(design.export(&ws.root, &checkout, true).is_err());
}
