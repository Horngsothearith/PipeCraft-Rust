use pipecraft_core::delimited;
use pipecraft_core::engine::{execute_step, run_project};
use pipecraft_core::error::CancelFlag;
use pipecraft_core::project::{Project, Step};
use pipecraft_core::records;
use pipecraft_core::table::Table;
use pipecraft_core::workbook;
use pipecraft_core::workspace::Workspace;
use std::io::{BufWriter, Cursor, Write};
use std::time::Instant;

fn build_csv(rows: usize) -> String {
    let regions = ["North", "South", "East", "West", "Central"];
    let categories = ["Office", "Hardware", "Paper", "Audio", "Desk", "Storage", "Travel", "Label"];
    let items = ["Notebook", "PenPack", "FolderSet", "MarkerBox", "DeskLamp", "BinderClip", "UsbHub", "MousePad"];
    let statuses = ["Paid", "Pending", "Shipped", "Refunded"];

    let mut out = String::with_capacity(rows * 68);
    out.push_str("OrderId,Region,Category,Item,Units,Price,Amount,Status,Tags\r\n");
    for i in 0..rows {
        use std::fmt::Write;
        let reg = regions[i % regions.len()];
        let cat = categories[(i * 3) % categories.len()];
        let item = items[(i * 7) % items.len()];
        let units = (i % 25) + 1;
        let price_cents = ((i % 90) + 10) * 100 + 25 * (i % 4);
        let amt_cents = units * price_cents;
        let status = statuses[(i * 5) % statuses.len()];
        let _ = write!(
            out,
            "{},{},{},{},{},{}.{:02},{}.{:02},{},\"A{},B{},C{}\"\r\n",
            100_000 + i,
            reg,
            cat,
            item,
            units,
            price_cents / 100,
            price_cents % 100,
            amt_cents / 100,
            amt_cents % 100,
            status,
            i % 50,
            i % 20,
            i % 10
        );
    }
    out
}

fn measure<T, F: FnOnce() -> T>(cat: &str, name: &str, f: F) -> (T, f64) {
    let t0 = Instant::now();
    let r = f();
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("{:<10} | {:<32} | {:>8.1} ms", cat, name, ms);
    (r, ms)
}

fn main() {
    let dir = std::env::temp_dir().join(format!("pipecraft_rust_bench_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ws = Workspace::open(&dir).unwrap();
    let cancel = CancelFlag::new();

    let n = 100_000usize;
    let csv_text = build_csv(n);
    std::fs::write(ws.input_dir().join("orders_100k.csv"), csv_text.as_bytes()).unwrap();
    let csv_mb = csv_text.len() as f64 / (1024.0 * 1024.0);
    println!("Rust Engine Benchmark: 100,000 rows x 9 cols (900,000 cells), raw CSV = {:.2} MB", csv_mb);
    println!("{}", "-".repeat(62));

    let (table100k, _) = measure("IO-Read", "CSV Read (100k x 9)", || {
        let txt = ws.read_input_text("orders_100k.csv").unwrap();
        delimited::parse(&txt, b',', &cancel).unwrap()
    });
    println!(
        "   -> Retained Arena Table RAM: {:.2} MB ({:.2} MB UTF-8 bytes + {:.2} MB offsets)",
        table100k.memory_bytes() as f64 / (1024.0 * 1024.0),
        table100k.arena_bytes() as f64 / (1024.0 * 1024.0),
        (table100k.memory_bytes() - table100k.arena_bytes()) as f64 / (1024.0 * 1024.0)
    );

    measure("IO-Write", "CSV Write (100k x 9)", || {
        let mut buf = BufWriter::with_capacity(65536, Vec::with_capacity(csv_text.len()));
        delimited::write(&table100k, &mut buf, b',', &cancel).unwrap();
        buf.flush().unwrap();
        buf.into_inner().unwrap().len()
    });

    // 50k JSON / JSONL
    let mut table50k = Table::with_capacity(table100k.headers(), 50_000, table100k.arena_bytes() / 2).unwrap();
    for r in 0..50_000 {
        table50k.push_row_from(&table100k, r).unwrap();
    }
    let (json_bytes, _) = measure("IO-Write", "JSON Write (50k x 9)", || {
        let mut out = Vec::with_capacity(8 * 1024 * 1024);
        records::write(&mut out, &table50k, "JSON", &cancel).unwrap();
        out
    });
    let (t_json, _) = measure("IO-Read", "JSON Read (50k x 9)", || {
        records::read(&json_bytes, "JSON", "", &cancel).unwrap()
    });
    println!("   -> JSON Retained RAM: {:.2} MB", t_json.memory_bytes() as f64 / (1024.0 * 1024.0));

    let (jsonl_bytes, _) = measure("IO-Write", "JSONL Write (50k x 9)", || {
        let mut out = Vec::with_capacity(8 * 1024 * 1024);
        records::write(&mut out, &table50k, "JSONL", &cancel).unwrap();
        out
    });
    measure("IO-Read", "JSONL Read (50k x 9)", || {
        records::read(&jsonl_bytes, "JSONL", "", &cancel).unwrap()
    });

    // 40k XML / Excel
    let mut table40k = Table::with_capacity(table100k.headers(), 40_000, table100k.arena_bytes() / 2).unwrap();
    for r in 0..40_000 {
        table40k.push_row_from(&table100k, r).unwrap();
    }
    let (xml_bytes, _) = measure("IO-Write", "XML Write (40k x 9)", || {
        let mut out = Vec::with_capacity(10 * 1024 * 1024);
        records::write(&mut out, &table40k, "XML", &cancel).unwrap();
        out
    });
    measure("IO-Read", "XML Read (40k x 9, auto-path)", || {
        records::read(&xml_bytes, "XML", "", &cancel).unwrap()
    });

    let (xlsx_bytes, _) = measure("IO-Write", "Excel Write (40k x 9)", || {
        let mut cur = Cursor::new(Vec::with_capacity(3 * 1024 * 1024));
        workbook::write_xlsx(&mut cur, &table40k, &cancel).unwrap();
        cur.into_inner()
    });
    measure("IO-Read", "Excel Read (40k x 9)", || {
        workbook::read_xlsx(&xlsx_bytes, "", &cancel).unwrap()
    });

    // Build lookup CSV (2000 rows)
    let mut lkp = Table::new(&["Item", "Supplier", "CostFactor"]).unwrap();
    let items = ["Notebook", "PenPack", "FolderSet", "MarkerBox", "DeskLamp", "BinderClip", "UsbHub", "MousePad"];
    for (i, &it) in items.iter().enumerate() {
        lkp.push_row(&[it, &format!("Sup_{}", i), "0.65"]).unwrap();
    }
    for i in items.len()..2000 {
        lkp.push_row(&[&format!("ExtraItem_{}", i), &format!("Sup_{}", i % 50), "0.70"]).unwrap();
    }
    {
        let mut f = std::fs::File::create(ws.input_dir().join("lookup_2k.csv")).unwrap();
        delimited::write(&lkp, &mut f, b',', &cancel).unwrap();
    }

    // Core transforms (100k)
    measure("Transform", "Filter (Text Equals)", || {
        execute_step(&ws, Some(&table100k), &Step::new("filter", &["Status", "Equals", "Paid"]), None, None, &cancel).unwrap()
    });
    measure("Transform", "Filter (Number > 500)", || {
        execute_step(&ws, Some(&table100k), &Step::new("filter", &["Amount", "Greater than", "500"]), None, None, &cancel).unwrap()
    });
    measure("Transform", "Clean (Uppercase)", || {
        execute_step(&ws, Some(&table100k), &Step::new("clean", &["Item", "Uppercase"]), None, None, &cancel).unwrap()
    });
    measure("Transform", "Unique (All columns)", || {
        execute_step(&ws, Some(&table100k), &Step::new("unique", &[""]), None, None, &cancel).unwrap()
    });
    measure("Transform", "Sort (Text, Item)", || {
        execute_step(&ws, Some(&table100k), &Step::new("sort", &["Item", "Text", "Ascending"]), None, None, &cancel).unwrap()
    });
    measure("Transform", "Sort (Number, Amount)", || {
        execute_step(&ws, Some(&table100k), &Step::new("sort", &["Amount", "Number", "Descending"]), None, None, &cancel).unwrap()
    });
    measure("Transform", "Group (Sum by Region)", || {
        execute_step(&ws, Some(&table100k), &Step::new("group", &["Region", "Sum", "Amount", "Total"]), None, None, &cancel).unwrap()
    });
    measure("Transform", "Group (Sum by OrderId)", || {
        execute_step(&ws, Some(&table100k), &Step::new("group", &["OrderId", "Sum", "Amount", "Total"]), None, None, &cancel).unwrap()
    });
    measure("Transform", "Join (100k x 2k lookup)", || {
        execute_step(&ws, Some(&table100k), &Step::new("join", &["lookup_2k.csv", "Item", "Item", "Left", "Sup_"]), None, None, &cancel).unwrap()
    });

    // Extra transforms (100k)
    measure("Extra", "Map (arith + upper + left)", || {
        execute_step(
            &ws,
            Some(&table100k),
            &Step::new(
                "map",
                &["*\nNet = round([Units] * [Price], 2)\nCode = upper(left([Item], 4)) & '-' & [Region]\nHigh = if([Amount] > 500, 'Y', 'N')"],
            ),
            None,
            None,
            &cancel,
        )
        .unwrap()
    });
    measure("Extra", "ParseFields (3 CSV fields)", || {
        execute_step(&ws, Some(&table100k), &Step::new("parseFields", &["Tags", "Comma", "T1,T2,T3"]), None, None, &cancel).unwrap()
    });
    measure("Extra", "Pivot (Sum: Cat x Region)", || {
        execute_step(&ws, Some(&table100k), &Step::new("pivot", &["Category", "Region", "Amount", "Sum"]), None, None, &cancel).unwrap()
    });
    measure("Extra", "RunningTotal (by Region)", || {
        execute_step(&ws, Some(&table100k), &Step::new("runningTotal", &["Amount", "CumAmt", "Region"]), None, None, &cancel).unwrap()
    });

    // E2E 6-Step Pipeline
    measure("Pipeline", "E2E: Read->Filter->Map->Group->Sort->Write", || {
        let mut p = Project { version: 1, name: "E2EBench".into(), steps: Vec::new(), links: Vec::new(), context: None };
        p.steps.push(Step::new("read", &["orders_100k.csv"]));
        p.steps.push(Step::new("filter", &["Amount", "Greater than", "100"]));
        p.steps.push(Step::new("map", &["*\nNet = round([Units] * [Price], 2)\nCode = upper(left([Item], 4))"]));
        p.steps.push(Step::new("group", &["Code", "Sum", "Net", "Revenue"]));
        p.steps.push(Step::new("sort", &["Revenue", "Number", "Descending"]));
        p.steps.push(Step::new("write", &["bench_out", "CSV"]));
        let res = run_project(&ws, &p, true, &cancel);
        assert!(res.error.is_none(), "E2E error: {:?}", res.error);
        res
    });

    drop(ws);
    let _ = std::fs::remove_dir_all(&dir);
}
