use pipecraft_core::context;
use pipecraft_core::delimited;
use pipecraft_core::engine::{execute_step, run_project};
use pipecraft_core::error::CancelFlag;
use pipecraft_core::extra;
use pipecraft_core::finder;
use pipecraft_core::git;
use pipecraft_core::project::{Project, Step};
use pipecraft_core::records;
use pipecraft_core::table::{Snapshot, Table};
use pipecraft_core::workbook;
use pipecraft_core::workspace::{check_name, Workspace};
use std::io::{Cursor, Write};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn temp_ws(tag: &str) -> (std::path::PathBuf, Workspace) {
    let dir = std::env::temp_dir().join(format!(
        "pipecraft_rust_test_{}_{}",
        tag,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ws = Workspace::open(&dir).unwrap();
    (dir, ws)
}

#[test]
fn csv_json_xml_xlsx_roundtrip_and_security() {
    let cancel = CancelFlag::new();
    let mut t = Table::new(&["ID", "Khmer", "Special", "FormulaLike", "Code"]).unwrap();
    t.push_row(&["1", "កម្ពុជា", "  leading & trailing  ", "=1+1", "00123"]).unwrap();
    t.push_row(&["2", "ទឹក អរគុណ", "line1\nline2\r\nline3\rline4", "=HYPERLINK(\"x\",\"y\")", "000"]).unwrap();
    t.push_row(&["3", "😀🚀", "\"quoted\" <tag> & 'apos'\t", "+1-2", ""]).unwrap();

    // CSV
    let mut csv_buf = Vec::new();
    delimited::write(&t, &mut csv_buf, b',', &cancel).unwrap();
    let csv_back = delimited::parse(std::str::from_utf8(&csv_buf).unwrap(), b',', &cancel).unwrap();
    assert_eq!(csv_back.headers(), t.headers());
    assert_eq!(csv_back.row_count(), t.row_count());
    for r in 0..t.row_count() {
        assert_eq!(csv_back.row_vec(r), t.row_vec(r));
    }

    // JSON & JSONL
    for fmt in ["JSON", "JSONL"] {
        let mut buf = Vec::new();
        records::write(&mut buf, &t, fmt, &cancel).unwrap();
        let back = records::read(&buf, fmt, "", &cancel).unwrap();
        assert_eq!(back.headers(), t.headers());
        assert_eq!(back.row_count(), t.row_count());
        for r in 0..t.row_count() {
            assert_eq!(back.row_vec(r), t.row_vec(r));
        }
    }

    // Reject duplicate JSON keys & leading zeros
    assert!(records::read(br#"[{"a":1,"a":2}]"#, "JSON", "", &cancel).is_err());
    assert!(records::read(br#"[{"a":01}]"#, "JSON", "", &cancel).is_err());

    // XML
    let mut xml_buf = Vec::new();
    records::write(&mut xml_buf, &t, "XML", &cancel).unwrap();
    let xml_back = records::read(&xml_buf, "XML", "", &cancel).unwrap();
    assert_eq!(xml_back.headers(), t.headers());
    assert_eq!(xml_back.row_count(), t.row_count());
    for r in 0..t.row_count() {
        assert_eq!(xml_back.row_vec(r), t.row_vec(r));
    }
    // Reject XML DTD
    assert!(records::read(
        b"<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY a \"b\">]><rows><row><c>1</c></row></rows>",
        "XML",
        "",
        &cancel
    )
    .is_err());

    // Excel (.xlsx)
    let mut xlsx_buf = Cursor::new(Vec::new());
    workbook::write_xlsx(&mut xlsx_buf, &t, &cancel).unwrap();
    let xlsx_back = workbook::read_xlsx(xlsx_buf.get_ref(), "", &cancel).unwrap();
    assert_eq!(xlsx_back.headers(), t.headers());
    assert_eq!(xlsx_back.row_count(), t.row_count());
    for r in 0..t.row_count() {
        assert_eq!(xlsx_back.row_vec(r), t.row_vec(r));
    }
}

#[test]
fn all_core_and_extra_transforms() {
    let (dir, ws) = temp_ws("transforms");
    let cancel = CancelFlag::new();

    // Example linear & branching jobs
    let ex = Project::example();
    let res = run_project(&ws, &ex, true, &cancel);
    assert!(res.error.is_none(), "example error: {:?}", res.error);
    assert_eq!(res.exported_file.as_deref(), Some("regional-sales.csv"));
    let exported = std::fs::read_to_string(ws.output_dir().join("regional-sales.csv")).unwrap();
    assert_eq!(
        exported,
        "Region,Revenue\r\nNorth,72\r\nEast,47\r\nSouth,42\r\nWest,39\r\n"
    );

    let br = Project::branching_example();
    let res2 = run_project(&ws, &br, true, &cancel);
    assert!(res2.error.is_none(), "branching error: {:?}", res2.error);
    assert_eq!(res2.rejected.len(), 1);

    // Map with Unicode graphemes, decimal precision, short-circuit if
    let data = delimited::parse(
        "Item,Qty,Amount,Code,Text\n Notebook ,3,36,001,A😀ក\nPen,0,2,002,abc\n",
        b',',
        &cancel,
    )
    .unwrap();
    let mapped = extra::exec_map(
        &data,
        "*\nItem = upper(trim([Item]))\nPrice = if([Qty] = 0, 0, round([Amount]/[Qty], 2))\nLen = length([Text])\nFirst2 = left([Text], 2)\nN = row()",
        &cancel,
    )
    .unwrap();
    assert_eq!(mapped.cell(0, 0), "NOTEBOOK");
    assert_eq!(mapped.cell(0, 5), "12");
    assert_eq!(mapped.cell(0, 6), "3");
    assert_eq!(mapped.cell(0, 7), "A😀");
    assert_eq!(mapped.cell(1, 5), "0");

    // ParseFields, Normalize, Denormalize, Pivot, Unpivot, RunningTotal, Validate
    let p_in = delimited::parse("K,Raw\nA,\"x,y\"\nB,\"m,n\"\n", b',', &cancel).unwrap();
    let pf = execute_step(&ws, Some(&p_in), &Step::new("parseFields", &["Raw", "Comma", "F1,F2"]), None, None, &cancel).unwrap();
    assert_eq!(pf.cell(0, 2), "x");
    assert_eq!(pf.cell(1, 3), "n");

    let piv_in = delimited::parse("K,N,V\nX,b,2\nX,b,4\nY,a,7\n", b',', &cancel).unwrap();
    let piv = execute_step(&ws, Some(&piv_in), &Step::new("pivot", &["K", "N", "V", "Sum"]), None, None, &cancel).unwrap();
    assert_eq!(piv.cell(0, 1), "6");
    assert_eq!(piv.cell(1, 2), "7");

    // Finder indexes 571+ names
    let cat = finder::catalog();
    assert!(cat.name_count >= 500);
    let hits = cat.search("tMap", None, true);
    assert_eq!(hits[0].local.unwrap().id, "map");

    drop(ws);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unicode_replace_bounds_and_no_underflow() {
    let (dir, ws) = temp_ws("unicode_replace");
    let cancel = CancelFlag::new();

    // UTF-8 byte length grows (2 -> 3), UTF-16 length shrinks (2 -> 1): must not underflow/panic!
    let mut t = Table::new(&["Text"]).unwrap();
    t.push_row(&["aa-aa-aa"]).unwrap();
    let step_shrink_u16 = Step::new("replace", &["Text", "aa", "ក"]);
    let out = execute_step(&ws, Some(&t), &step_shrink_u16, None, None, &cancel).unwrap();
    assert_eq!(out.cell(0, 0), "ក-ក-ក");

    // UTF-8 byte length shrinks (3 -> 2), UTF-16 length grows (1 -> 2): must enforce MAX_CELL bound!
    let big_khmer = "ក".repeat(200_000);
    let mut t2 = Table::new(&["Text"]).unwrap();
    t2.push_row(&[big_khmer.as_str()]).unwrap();
    let step_grow_u16 = Step::new("replace", &["Text", "ក", "ab"]);
    let err = execute_step(&ws, Some(&t2), &step_grow_u16, None, None, &cancel).unwrap_err();
    assert!(err.to_string().contains("262,144"), "unexpected error: {}", err);

    drop(ws);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unicode_map_case_contains_crlf_and_error_offset() {
    let cancel = CancelFlag::new();

    // Non-ASCII column override (*) and case-insensitive duplicate detection
    let mut t = Table::new(&["Café", "Text"]).unwrap();
    t.push_row(&["crème", "A\r\nB"]).unwrap();
    let mapped = extra::exec_map(
        &t,
        "*\nCAFÉ = upper([Café])\nC1 = contains('İ', 'i\u{0307}')\nC2 = contains('Ⱥ', 'ⱥ')\nLen = length([Text])\nL2 = left([Text], 2)\nR2 = right([Text], 2)",
        &cancel,
    )
    .unwrap();
    assert_eq!(mapped.headers()[0], "CAFÉ");
    assert_eq!(mapped.col_count(), 7);
    assert_eq!(mapped.cell(0, 0), "CRÈME");
    assert_eq!(mapped.cell(0, 2), "true");
    assert_eq!(mapped.cell(0, 3), "true");
    assert_eq!(mapped.cell(0, 4), "3");
    assert_eq!(mapped.cell(0, 5), "A\r\n");
    assert_eq!(mapped.cell(0, 6), "\r\nB");

    // Duplicate non-ASCII output names rejected
    let dup = extra::exec_map(&t, "Café = 'a'\nCAFÉ = 'b'", &cancel);
    assert!(dup.is_err());

    // Parser error reports char position (not byte position) after non-ASCII text
    // "Out = 'កក' @" -> 12 chars before '@' => Character 13
    let err = extra::exec_map(&t, "Out = 'កក' @", &cancel).unwrap_err();
    assert!(
        err.to_string().contains("Character 12") || err.to_string().contains("Character 13"),
        "expected char-based error offset, got: {}",
        err
    );
    assert!(
        !err.to_string().contains("Character 16"),
        "error offset appears to be UTF-8 byte offset: {}",
        err
    );
}

#[test]
fn unicode_table_index_headers_and_snapshot_truncation() {
    // Symmetric case folding: "k" <-> "K" (Kelvin sign U+212A)
    let t_ascii = Table::new(&["k"]).unwrap();
    assert_eq!(t_ascii.index_of("K").unwrap(), 0);
    let t_kelvin = Table::new(&["K"]).unwrap();
    assert_eq!(t_kelvin.index_of("k").unwrap(), 0);

    // Reject U+2028, U+2029, U+FEFF in headers
    assert!(Table::new(&["a\u{2028}b"]).is_err());
    assert!(Table::new(&["a\u{2029}b"]).is_err());
    assert!(Table::new(&["\u{FEFF}Order"]).is_err());

    // Snapshot grapheme-aware truncation does not split combining clusters
    let mut t = Table::new(&["Cluster"]).unwrap();
    let long_combining = "e\u{0301}".repeat(600);
    t.push_row(&[long_combining.as_str()]).unwrap();
    let snap = Snapshot::from_table_limit(&t, 10);
    assert!(snap.shortened);
    let cell = &snap.rows[0][0];
    assert!(cell.ends_with("\u{0301}…"), "combining mark was split: {:?}", &cell[cell.len() - 10..]);
    assert_eq!(cell.chars().count(), 1001); // 500 * (e + combining acute) + '…'
}

#[test]
fn unicode_bom_stripping_across_formats() {
    let (dir, ws) = temp_ws("unicode_bom");
    let cancel = CancelFlag::new();

    // CSV with UTF-8 BOM
    let csv = "\u{FEFF}Order,Region\n1,North\n";
    let t = delimited::parse(csv, b',', &cancel).unwrap();
    assert_eq!(t.headers(), &["Order", "Region"]);

    // Context with UTF-8 BOM
    let ctx = context::parse_context(Some("\u{FEFF}region=ភ្នំពេញ\n")).unwrap();
    assert_eq!(ctx.get("region").map(String::as_str), Some("ភ្នំពេញ"));

    // Project JSON with UTF-8 BOM
    let proj = Project::example();
    let raw_json = proj.serialize().unwrap();
    let mut bom_json = vec![0xEF, 0xBB, 0xBF];
    bom_json.extend_from_slice(&raw_json);
    let loaded = Project::deserialize(&bom_json).unwrap();
    assert_eq!(loaded.name, proj.name);

    // Workspace BOM-prefixed context, saved.txt, saved-references.txt
    std::fs::write(
        ws.contexts_dir().join("bom.ctx.txt"),
        "\u{FEFF}k=v\r\n".as_bytes(),
    )
    .unwrap();
    assert_eq!(ws.open_context("bom").unwrap(), "k=v\r\n");

    std::fs::write(
        ws.root.join("saved.txt"),
        "\u{FEFF}map\r\nfilter\r\n".as_bytes(),
    )
    .unwrap();
    let saved = ws.read_saved();
    assert!(saved.contains("map"));
    assert!(saved.contains("filter"));

    let khmer_ref = "ក".repeat(100); // 300 UTF-8 bytes, 100 chars <= 128
    std::fs::write(
        ws.root.join("saved-references.txt"),
        format!("\u{FEFF}{}\r\n", khmer_ref).as_bytes(),
    )
    .unwrap();
    let refs = ws.read_saved_references();
    assert!(refs.contains(&khmer_ref));

    // check_name rejects BOM and BiDi controls, allows Unicode names
    assert!(check_name("របាយការណ៍").is_ok());
    assert!(check_name("\u{FEFF}report").is_err());
    assert!(check_name("bad\u{202E}name").is_err());
    assert!(check_name("bad\u{2066}name").is_err());

    // git::ensure_gitignore with BOM-prefixed .gitignore does not duplicate .session
    let ig_path = ws.root.join(".gitignore");
    std::fs::write(
        &ig_path,
        "\u{FEFF}.session\r\n*.tmp\r\nOutput/\r\nConnections/\r\n".as_bytes(),
    )
    .unwrap();
    git::ensure_gitignore(&ws.root).unwrap();
    git::ensure_gitignore(&ws.root).unwrap();
    let after = std::fs::read_to_string(&ig_path).unwrap();
    assert_eq!(after.matches(".session").count(), 1);
    assert_eq!(after.matches(".publish/").count(), 1);

    drop(ws);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unicode_xlsx_sheet_case_and_ooxml_escapes() {
    let cancel = CancelFlag::new();

    // Literal "_x0041_" and "_x005F_x0041_" round-trip through write_xlsx -> read_xlsx
    let mut t = Table::new(&["Code", "Escaped"]).unwrap();
    t.push_row(&["_x0041_", "_x005F_x0041_"]).unwrap();
    t.push_row(&["prefix_x000A_suffix", "😀"]).unwrap();
    let mut xlsx_buf = Cursor::new(Vec::new());
    workbook::write_xlsx(&mut xlsx_buf, &t, &cancel).unwrap();
    let back = workbook::read_xlsx(xlsx_buf.get_ref(), "", &cancel).unwrap();
    assert_eq!(back.cell(0, 0), "_x0041_");
    assert_eq!(back.cell(0, 1), "_x005F_x0041_");
    assert_eq!(back.cell(1, 0), "prefix_x000A_suffix");
    assert_eq!(back.cell(1, 1), "😀");

    // Non-ASCII sheet lookup ("Données" vs "données") + sharedStrings _xHHHH_ & surrogate pair decoding
    let mut custom = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut custom);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zip.start_file("[Content_Types].xml", opts).unwrap();
        zip.write_all(
            br#"<?xml version="1.0" encoding="utf-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>"#,
        )
        .unwrap();
        zip.start_file("_rels/.rels", opts).unwrap();
        zip.write_all(
            br#"<?xml version="1.0" encoding="utf-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#,
        )
        .unwrap();
        zip.start_file("xl/workbook.xml", opts).unwrap();
        zip.write_all(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><sheets><sheet name=\"Données\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>".as_bytes(),
        )
        .unwrap();
        zip.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
        zip.write_all(
            br#"<?xml version="1.0" encoding="utf-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/></Relationships>"#,
        )
        .unwrap();
        zip.start_file("xl/sharedStrings.xml", opts).unwrap();
        zip.write_all(
            br#"<?xml version="1.0" encoding="utf-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>Col</t></si><si><t>_xD83D__xDE00_</t></si><si><t>_x005F_x0041_</t></si></sst>"#,
        )
        .unwrap();
        zip.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
        zip.write_all(
            br#"<?xml version="1.0" encoding="utf-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row><row r="2"><c r="A2" t="s"><v>1</v></c></row><row r="3"><c r="A3" t="s"><v>2</v></c></row></sheetData></worksheet>"#,
        )
        .unwrap();
        zip.finish().unwrap();
    }

    let tbl = workbook::read_xlsx(custom.get_ref(), "données", &cancel).unwrap();
    assert_eq!(tbl.headers(), &["Col"]);
    assert_eq!(tbl.cell(0, 0), "😀");
    assert_eq!(tbl.cell(1, 0), "_x0041_");
}

#[test]
fn unicode_json_errors_and_xml_names_and_validation() {
    let cancel = CancelFlag::new();

    // JSON unexpected non-ASCII character decodes '€' and reports char offset
    let err1 = records::read("[{\"k\":€}]".as_bytes(), "JSON", "", &cancel).unwrap_err();
    assert!(err1.to_string().contains("'€'"), "got: {}", err1);
    assert!(err1.to_string().contains("position 7"), "got: {}", err1);

    // JSON invalid non-ASCII escape decodes '\€' instead of first UTF-8 byte
    let err2 = records::read("[{\"k\":\"\\€\"}]".as_bytes(), "JSON", "", &cancel).unwrap_err();
    assert!(err2.to_string().contains("'\\€'"), "got: {}", err2);

    // XML round-trip with emoji header and literal "_x0020_" header
    let mut t = Table::new(&["😀", "_x0020_"]).unwrap();
    t.push_row(&["hello", "world"]).unwrap();
    let mut xml_buf = Vec::new();
    records::write(&mut xml_buf, &t, "XML", &cancel).unwrap();
    let back = records::read(&xml_buf, "XML", "", &cancel).unwrap();
    assert_eq!(back.headers(), &["😀", "_x0020_"]);
    assert_eq!(back.row_vec(0), vec!["hello", "world"]);

    // XML decoding without header attribute for 5-digit hex and surrogate pairs
    let ext_xml = b"<?xml version=\"1.0\" encoding=\"utf-8\"?><rows><row><_x1F600_>a</_x1F600_><_xD83D__xDE80_>b</_xD83D__xDE80_></row></rows>";
    let ext = records::read(ext_xml, "XML", "", &cancel).unwrap();
    assert_eq!(ext.headers(), &["😀", "🚀"]);
    assert_eq!(ext.row_vec(0), vec!["a", "b"]);

    // XML rejects illegal XML 1.0 control character \x01
    let mut bad = Table::new(&["A"]).unwrap();
    bad.push_row(&["bad\x01val"]).unwrap();
    let mut out = Vec::new();
    assert!(records::write(&mut out, &bad, "XML", &cancel).is_err());
}

#[test]
fn unicode_context_and_project_char_limits_and_summary() {
    let khmer_300 = "ក".repeat(300); // 900 UTF-8 bytes, 300 chars <= 512
    assert_eq!(khmer_300.len(), 900);
    assert_eq!(khmer_300.chars().count(), 300);

    // Context accepts 300-char Khmer value
    let ctx_str = format!("label={}\n", khmer_300);
    let vars = context::parse_context(Some(&ctx_str)).unwrap();
    assert_eq!(vars.get("label").map(String::as_str), Some(khmer_300.as_str()));

    // Project accepts 300-char Khmer step value and resolves ${label} cleanly
    let mut p = Project::example();
    p.context = Some(ctx_str);
    p.steps[1].values[2] = "${label}".to_string();
    assert!(p.validate().is_ok());
    assert!(context::resolve_project(&mut p).is_ok());
    assert_eq!(p.steps[1].values[2], khmer_300);

    // Step::summary truncates on grapheme boundary without splitting combining marks
    let long_comb = "e\u{0301}".repeat(80);
    let step = Step::new("read", &[long_comb.as_str()]);
    let sum = step.summary();
    assert!(sum.ends_with("\u{0301}…"), "summary split grapheme: {:?}", sum);
}

#[test]
fn unicode_git_validation_and_inspect() {
    // Branch validation allows Unicode and rejects invalid git ref patterns
    assert!(git::validate_branch("feature/café").is_ok());
    assert!(git::validate_branch("release/របាយការណ៍").is_ok());
    assert!(git::validate_branch("").is_err());
    assert!(git::validate_branch("-flag").is_err());
    assert!(git::validate_branch("a..b").is_err());
    assert!(git::validate_branch("a@{b}").is_err());
    assert!(git::validate_branch("main.lock").is_err());
    assert!(git::validate_branch("bad name").is_err());
    assert!(git::validate_branch("bad~1").is_err());
    assert!(git::validate_branch("\u{FEFF}main").is_err());

    // Remote URL validation allows Unicode in SCP-style path
    assert!(git::validate_remote_url("git@github.com:org/café-flows.git").is_ok());
    assert!(git::validate_remote_url("git@github.com:org/របាយការណ៍.git").is_ok());
    assert!(git::validate_remote_url("git@github.com:org/bad repo.git").is_err());

    // End-to-end inspect with Unicode filenames if git is installed
    if git::find_git().is_some() {
        let (dir, ws) = temp_ws("unicode_git");
        let cancel = CancelFlag::new();
        git::initialize(&ws, "main", "", &cancel).unwrap();
        std::fs::write(ws.projects_dir().join("Café.flow.json"), b"{}").unwrap();
        std::fs::write(ws.projects_dir().join("របាយការណ៍.flow.json"), b"{}").unwrap();

        let status = git::inspect(&ws, &cancel).unwrap();
        assert!(status.initialized);
        assert!(
            status
                .changes
                .iter()
                .any(|c| c.path == "Projects/របាយការណ៍.flow.json"),
            "missing Khmer file in git changes: {:?}",
            status.changes
        );
        assert!(
            status.changes.iter().any(|c| {
                c.path == "Projects/Café.flow.json" || c.path == "Projects/Cafe\u{0301}.flow.json"
            }),
            "missing Café file in git changes: {:?}",
            status.changes
        );
        assert!(
            status.changes.iter().all(|c| !c.path.contains('\\')),
            "found octal-escaped path in git changes: {:?}",
            status.changes
        );

        drop(ws);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
