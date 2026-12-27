use crate::error::{FlowError, FlowResult};
use crate::graph::{check_layout, ExecutionGraph, Link};
use crate::workspace::{check_input_name, check_name};
use ahash::AHashSet;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use unicode_segmentation::UnicodeSegmentation;

pub const MAX_STEPS: usize = 60;
pub const UPSERT_BY_KEY: &str = "Upsert by key";

#[derive(Clone, Debug)]
pub struct FieldDef {
    pub label: &'static str,
    pub kind: &'static str, // "text" | "column" | "choice" | "file" | "table"
    pub initial: &'static str,
    pub choices: &'static [&'static str],
}

#[derive(Clone, Debug)]
pub struct ComponentDef {
    pub id: &'static str,
    pub family: &'static str,
    pub name: &'static str,
    pub help: &'static str,
    pub tags: &'static str,
    pub fields: &'static [FieldDef],
}

impl ComponentDef {
    pub fn is_source(&self) -> bool {
        self.family == "Sources"
    }
    pub fn is_output(&self) -> bool {
        self.family == "Output"
    }
    pub fn is_writer(&self) -> bool {
        self.is_output() && self.id != "log" && self.id != "dbOutput"
    }
    pub fn flow_role(&self) -> &'static str {
        if self.is_source() {
            "Source"
        } else if self.is_output() {
            "Target"
        } else {
            "Transform"
        }
    }
    pub fn input_count(&self) -> usize {
        if self.is_source() {
            0
        } else if self.id == "joinRows" || self.id == "unionRows" {
            2
        } else {
            1
        }
    }
    pub fn has_reject(&self) -> bool {
        matches!(self.id, "filter" | "unique" | "validate")
    }
}

const CSV_TSV: &[&str] = &[".csv", ".tsv"];
const XLSX_EXT: &[&str] = &[".xlsx"];
const JSON_EXT: &[&str] = &[".json", ".jsonl"];
const XML_EXT: &[&str] = &[".xml"];

const fn f_text(label: &'static str, initial: &'static str) -> FieldDef {
    FieldDef { label, kind: "text", initial, choices: &[] }
}
const fn f_col(label: &'static str) -> FieldDef {
    FieldDef { label, kind: "column", initial: "", choices: &[] }
}
const fn f_choice(label: &'static str, choices: &'static [&'static str]) -> FieldDef {
    FieldDef { label, kind: "choice", initial: choices[0], choices }
}
const fn f_file(extensions: &'static [&'static str]) -> FieldDef {
    FieldDef { label: "File in Workspace\\Input", kind: "file", initial: "", choices: extensions }
}
const fn f_table(label: &'static str, initial: &'static str) -> FieldDef {
    FieldDef { label, kind: "table", initial, choices: &[] }
}
const fn f_conn() -> FieldDef {
    FieldDef { label: "Saved DB connection", kind: "connection", initial: "", choices: &[] }
}

pub static COMPONENTS: &[ComponentDef] = &[
    // Sources
    ComponentDef {
        id: "read", family: "Sources", name: "Read file",
        help: "Load a UTF-8 CSV or TSV with a header row from your Input folder.",
        tags: "import delimited open csv tsv",
        fields: &[f_file(CSV_TSV)],
    },
    ComponentDef {
        id: "readExcel", family: "Sources", name: "Read Excel",
        help: "Load a worksheet from an .xlsx workbook in your Input folder. Leave Sheet blank for the first sheet.",
        tags: "import xlsx spreadsheet workbook excel sheet",
        fields: &[f_file(XLSX_EXT), f_text("Sheet name (optional)", "")],
    },
    ComponentDef {
        id: "readJson", family: "Sources", name: "Read JSON",
        help: "Load a UTF-8 JSON array or JSON Lines (.jsonl) file from your Input folder. Leave Path blank to auto-detect records.",
        tags: "import json jsonl ndjson records open",
        fields: &[f_file(JSON_EXT), f_choice("Format", &["JSON", "JSONL"]), f_text("Record path (optional)", "")],
    },
    ComponentDef {
        id: "readXml", family: "Sources", name: "Read XML",
        help: "Load repeating records from a local UTF-8 XML file in your Input folder. Leave Path blank to auto-detect records.",
        tags: "import xml records open",
        fields: &[f_file(XML_EXT), f_text("Record path (optional)", "")],
    },
    ComponentDef {
        id: "dbConnection", family: "Sources", name: "DB Connection",
        help: "Test a saved SQL Server, PostgreSQL, MySQL or ODBC connection, or list its tables.",
        tags: "database db connection sql server postgres postgresql mysql odbc sqlite tDBConnection tPostgresqlConnection tMysqlConnection tMSSqlConnection",
        fields: &[f_conn(), f_choice("Action", &["Test connection", "List tables"])],
    },
    ComponentDef {
        id: "dbInput", family: "Sources", name: "DB Input",
        help: "Run a SQL SELECT query against a saved database connection. Supports SQL Server, PostgreSQL, MySQL and ODBC.",
        tags: "database db input query select sql server postgres postgresql mysql odbc sqlite tDBInput tPostgresqlInput tMysqlInput tMSSqlInput",
        fields: &[f_conn(), f_table("SQL query", "SELECT 1 AS ok"), f_text("Row limit (0 = all)", "1000")],
    },
    ComponentDef {
        id: "paste", family: "Sources", name: "Paste table",
        help: "Paste text with a header row. The text is saved inside this project.",
        tags: "clipboard csv tsv manual input",
        fields: &[f_choice("Separator", &["Tab", "Comma", "Semicolon"]), f_table("Table with headers", "")],
    },
    ComponentDef {
        id: "sample", family: "Sources", name: "Sample orders",
        help: "Start with 12 fictional orders built into the app. No files are needed.",
        tags: "example demo data",
        fields: &[],
    },
    ComponentDef {
        id: "generate", family: "Sources", name: "Generate rows",
        help: "Create a numeric sequence. Use Map columns to add values or labels.",
        tags: "row generator tRowGenerator range counter series",
        fields: &[f_text("Row count", "10"), f_text("Column name", "Number"), f_text("Start", "1"), f_text("Increment", "1")],
    },
    // Prepare
    ComponentDef {
        id: "filter", family: "Prepare", name: "Filter rows",
        help: "Keep rows that pass a test. Connect Reject to use the other rows. Text tests ignore case. Numbers use a decimal point.",
        tags: "where greater less",
        fields: &[
            f_col("Column"),
            f_choice("Condition", &["Equals", "Does not equal", "Contains", "Starts with", "Greater than", "At least", "Less than", "At most", "Is blank", "Is not blank"]),
            f_text("Value", ""),
        ],
    },
    ComponentDef {
        id: "select", family: "Prepare", name: "Select columns",
        help: "Keep columns in the order listed. Separate names with commas. Quote names containing a comma.",
        tags: "map fields drop reorder",
        fields: &[f_text("Columns to keep", "")],
    },
    ComponentDef {
        id: "rename", family: "Prepare", name: "Rename column",
        help: "Give one column a new, unique header.",
        tags: "map field header",
        fields: &[f_col("Column"), f_text("New name", "")],
    },
    ComponentDef {
        id: "clean", family: "Prepare", name: "Clean text",
        help: "Change spacing or letter case in one column.",
        tags: "trim uppercase lowercase",
        fields: &[f_col("Column"), f_choice("Operation", &["Trim spaces", "Uppercase", "Lowercase"])],
    },
    ComponentDef {
        id: "replace", family: "Prepare", name: "Replace text",
        help: "Replace exact, case-sensitive text within a column.",
        tags: "find substitute",
        fields: &[f_col("Column"), f_text("Find", ""), f_text("Replace with", "")],
    },
    ComponentDef {
        id: "fill", family: "Prepare", name: "Fill blanks",
        help: "Set a value for empty or whitespace-only cells.",
        tags: "null missing default",
        fields: &[f_col("Column"), f_text("Value", "")],
    },
    ComponentDef {
        id: "unique", family: "Prepare", name: "Remove duplicates",
        help: "Keep the first row for each exact key. Leave the key blank to compare entire rows. Connect Reject to use duplicates.",
        tags: "distinct deduplicate unique",
        fields: &[f_col("Key column (optional)")],
    },
    ComponentDef {
        id: "sort", family: "Prepare", name: "Sort rows",
        help: "Order text or numbers. Rows with equal values keep their original order.",
        tags: "order by",
        fields: &[f_col("Column"), f_choice("Type", &["Text", "Number"]), f_choice("Direction", &["Ascending", "Descending"])],
    },
    ComponentDef {
        id: "limit", family: "Prepare", name: "Limit rows",
        help: "Keep up to this many rows from the start of the table.",
        tags: "top first head sample",
        fields: &[f_text("Row count", "10")],
    },
    ComponentDef {
        id: "sampleRows", family: "Prepare", name: "Sample rows",
        help: "Choose up to this many random rows without replacement, in input order. Reuse the seed for the same sample.",
        tags: "random subset tSampleRow",
        fields: &[f_text("Row count", "10"), f_text("Seed", "1")],
    },
    ComponentDef {
        id: "validate", family: "Prepare", name: "Validate rows",
        help: "Check a column. Main carries the selected rows and Reject carries the rest. Stop on error fails at the first invalid row.",
        tags: "rejects check schema tSchemaComplianceCheck quality",
        fields: &[
            f_col("Column"),
            f_choice("Rule", &["Not blank", "Number", "Whole number", "Date (yyyy-MM-dd)", "Boolean"]),
            f_choice("Action", &["Keep valid", "Keep invalid", "Stop on error"]),
        ],
    },
    // Transform
    ComponentDef {
        id: "add", family: "Transform", name: "Add column",
        help: "Add a column with a constant value or sequential row numbers starting at 1.",
        tags: "generate index fields",
        fields: &[f_text("New column", "Row"), f_choice("Fill with", &["Row number", "Constant"]), f_text("Constant value", "")],
    },
    ComponentDef {
        id: "split", family: "Transform", name: "Split column",
        help: "Split at the first occurrence of a separator. Keep the left part and add the right part in a new column.",
        tags: "parse text",
        fields: &[f_col("Column"), f_text("Separator", "-"), f_text("New column", "Part")],
    },
    ComponentDef {
        id: "merge", family: "Transform", name: "Merge columns",
        help: "Combine two fields into a new column. Both original fields are kept.",
        tags: "concatenate combine",
        fields: &[f_col("Left column"), f_col("Right column"), f_text("Separator", " "), f_text("New column", "Combined")],
    },
    ComponentDef {
        id: "math", family: "Transform", name: "Calculate",
        help: "Use two numeric columns to create a new one. Numbers use a decimal point.",
        tags: "math multiply divide add subtract",
        fields: &[f_col("Left column"), f_choice("Operation", &["Multiply", "Divide", "Add", "Subtract"]), f_col("Right column"), f_text("New column", "Result")],
    },
    ComponentDef {
        id: "duplicate", family: "Transform", name: "Duplicate rows",
        help: "Send the same table to several branches. Connect each destination to the main output.",
        tags: "duplicate replicate fanout copy split branch",
        fields: &[],
    },
    ComponentDef {
        id: "dbRow", family: "Transform", name: "DB Row",
        help: "Run a parameterized SQL statement on a saved database connection during Run flow. Use [Column] to bind row values safely. Preview does not modify the database.",
        tags: "database db row execute sql statement update delete postgres postgresql mysql mssql sqlserver odbc sqlite tDBRow tPostgresqlRow tMysqlRow tMSSqlRow",
        fields: &[f_conn(), f_table("SQL statement", ""), f_choice("Execution", &["Run once", "Run per row"])],
    },
    ComponentDef {
        id: "map", family: "Transform", name: "Map columns",
        help: "Write one output per line, e.g. Total = [Price] * [Qty]. Start with * to keep all inputs. Each formula reads the original row.",
        tags: "tMap expression mapper derive formula calculate if round concat string fields",
        fields: &[f_table("Output = expression", "*")],
    },
    ComponentDef {
        id: "parseFields", family: "Transform", name: "Parse fields",
        help: "Read a delimited record in each cell. Append one column per field. Double quotes protect separators and line breaks.",
        tags: "extract delimited fields tExtractDelimitedFields csv tsv split text",
        fields: &[f_col("Record column"), f_choice("Separator", &["Comma", "Tab", "Semicolon", "Pipe"]), f_text("New names, comma separated", "First,Second")],
    },
    ComponentDef {
        id: "normalize", family: "Transform", name: "Normalize",
        help: "Split a cell into rows at each exact separator. Repeat the other columns.",
        tags: "tNormalize explode list split rows",
        fields: &[f_col("List column"), f_text("Separator", ","), f_choice("Empty or whitespace items", &["Keep blanks", "Skip blanks"])],
    },
    ComponentDef {
        id: "unpivot", family: "Transform", name: "Unpivot",
        help: "Keep one key and turn each other column into a name and value pair per row.",
        tags: "unpivot columns to rows melt transpose tUnpivotRow",
        fields: &[f_col("Key column"), f_text("Name column", "Attribute"), f_text("Value column", "Value")],
    },
    ComponentDef {
        id: "runningTotal", family: "Transform", name: "Running total",
        help: "Accumulate a numeric column in input order. Optionally track a separate total for each exact key.",
        tags: "cumulative sum window balance",
        fields: &[f_col("Value column"), f_text("New column", "RunningTotal"), f_col("Group by (optional)")],
    },
    // Combine
    ComponentDef {
        id: "append", family: "Combine", name: "Append file",
        help: "Add rows from a second CSV or TSV with the same headers in the same order.",
        tags: "union concatenate read",
        fields: &[f_file(CSV_TSV)],
    },
    ComponentDef {
        id: "join", family: "Combine", name: "Join file",
        help: "Match exact keys from a second CSV or TSV. The lookup key must be unique. Additional columns receive a prefix.",
        tags: "lookup left inner",
        fields: &[f_file(CSV_TSV), f_col("Key in this flow"), f_text("Key in file", ""), f_choice("Join type", &["Left", "Inner"]), f_text("Prefix", "Other_")],
    },
    ComponentDef {
        id: "joinRows", family: "Combine", name: "Join rows",
        help: "Return one row per exact key match in the lookup input. Left also keeps unmatched main rows. The prefix applies to added columns.",
        tags: "joinRows left inner merge lookup",
        fields: &[f_col("Key in main input"), f_col("Key in lookup input"), f_choice("Join type", &["Left", "Inner"]), f_text("Prefix", "Other_")],
    },
    ComponentDef {
        id: "unionRows", family: "Combine", name: "Union rows",
        help: "Append the second input after the main input. Both need identical headers in the same order. Duplicates are kept.",
        tags: "unionRows unite concatenate combine stack",
        fields: &[],
    },
    ComponentDef {
        id: "group", family: "Combine", name: "Group and aggregate",
        help: "Summarize each group of equal keys. For Count, leave the value column empty.",
        tags: "group by count sum average min max",
        fields: &[f_col("Group by"), f_choice("Measure", &["Count", "Sum", "Average", "Minimum", "Maximum"]), f_col("Value column"), f_text("Result column", "Total")],
    },
    ComponentDef {
        id: "denormalize", family: "Combine", name: "Denormalize",
        help: "Join values in row order for each exact key. Return just the key and joined column.",
        tags: "tDenormalize aggregate list concatenate group",
        fields: &[f_col("Key column"), f_col("Value column"), f_text("Separator", ","), f_text("New column", "Values")],
    },
    ComponentDef {
        id: "pivot", family: "Combine", name: "Pivot",
        help: "Turn names into columns for each exact key. Missing values stay blank. Count ignores the value column.",
        tags: "tPivotToColumnsDelimited rows to columns crosstab transpose",
        fields: &[f_col("Key column"), f_col("Column containing names"), f_col("Value column"), f_choice("For each key and name", &["Reject duplicates", "First", "Last", "Sum", "Count"])],
    },
    // Output
    ComponentDef {
        id: "log", family: "Output", name: "Log rows",
        help: "Inspect a sample of the input rows in the run log without creating a file.",
        tags: "log console display preview print",
        fields: &[],
    },
    ComponentDef {
        id: "write", family: "Output", name: "Write file",
        help: "Run to create a new UTF-8 CSV or TSV in Output. Existing files are preserved. Preview never writes a file.",
        tags: "export save delimited",
        fields: &[f_text("File name without extension", "results"), f_choice("Format", &["CSV", "TSV"])],
    },
    ComponentDef {
        id: "writeExcel", family: "Output", name: "Write Excel",
        help: "Run to create a new .xlsx workbook in Output. Cells are written as literal text. Existing files are preserved.",
        tags: "export save xlsx spreadsheet workbook excel",
        fields: &[f_text("File name without extension", "results")],
    },
    ComponentDef {
        id: "writeJson", family: "Output", name: "Write JSON",
        help: "Run to create a new UTF-8 JSON or JSON Lines file in Output. Existing files are preserved. Preview never writes a file.",
        tags: "export save json jsonl ndjson",
        fields: &[f_text("File name without extension", "results"), f_choice("Format", &["JSON", "JSONL"])],
    },
    ComponentDef {
        id: "writeXml", family: "Output", name: "Write XML",
        help: "Run to create a new UTF-8 XML file in Output. Existing files are preserved. Preview never writes a file.",
        tags: "export save xml",
        fields: &[f_text("File name without extension", "results")],
    },
    ComponentDef {
        id: "dbOutput", family: "Output", name: "DB Output",
        help: "Check incoming columns against the last successful run and the live target. Preview never writes.",
        tags: "database db output export insert table schema drift metadata sql server postgres postgresql mysql odbc sqlite tDBOutput tPostgresqlOutput tMysqlOutput tMSSqlOutput",
        fields: &[
            f_conn(),
            f_text("Table name", "results"),
            f_choice("Action on table", &["Append rows", "Create table if missing", "Truncate and insert", UPSERT_BY_KEY]),
            f_text("Batch size", "500"),
            f_choice("On schema change", &["Show error", "Override"]),
            f_text("Unique key column(s) (comma-separated, private PostgreSQL worker)", ""),
        ],
    },
];

pub fn component_by_id(id: &str) -> Option<&'static ComponentDef> {
    COMPONENTS.iter().find(|c| c.id == id)
}

pub fn require_component(id: &str) -> FlowResult<&'static ComponentDef> {
    component_by_id(id).ok_or_else(|| {
        FlowError::invalid("Unknown component. Choose a project made with this version.")
    })
}

static KEY_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn new_key() -> String {
    let n = KEY_SEQ.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    format!("{:016x}{:016x}", t, n)
}

fn default_coord() -> f64 {
    -1.0
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Step {
    #[serde(rename = "component")]
    pub id: String,
    pub values: Vec<String>,
    #[serde(default = "new_key")]
    pub key: String,
    #[serde(default = "default_coord")]
    pub x: f64,
    #[serde(default = "default_coord")]
    pub y: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl Step {
    pub fn new(id: &str, overrides: &[&str]) -> Self {
        let mut values: Vec<String> = component_by_id(id)
            .map(|d| d.fields.iter().map(|f| f.initial.to_string()).collect())
            .unwrap_or_default();
        for (i, v) in overrides.iter().enumerate() {
            if i < values.len() {
                values[i] = (*v).to_string();
            }
        }
        // Preserve the five-field desktop format for all existing actions.
        if id == "dbOutput" && values[2] != UPSERT_BY_KEY {
            values.truncate(5);
        }
        Self {
            id: id.to_string(),
            values,
            key: new_key(),
            x: -1.0,
            y: -1.0,
            label: None,
        }
    }

    pub fn display_name(&self) -> String {
        if let Some(ref lbl) = self.label {
            if !lbl.trim().is_empty() {
                return lbl.clone();
            }
        }
        component_by_id(&self.id)
            .map(|c| c.name.to_string())
            .unwrap_or_else(|| self.id.clone())
    }

    pub fn summary(&self) -> String {
        let v = &self.values;
        let text = match self.id.as_str() {
            "sample" => "12 rows  ·  6 columns".to_string(),
            "paste" => format!(
                "{} separated  ·  {}",
                v.first().map(String::as_str).unwrap_or(""),
                if v.get(1).map(|s| s.is_empty()).unwrap_or(true) {
                    "Paste a table"
                } else {
                    "Embedded table"
                }
            ),
            "map" => {
                let s = v.first().map(String::as_str).unwrap_or("");
                if s.trim().is_empty() { "Choose settings".into() } else { s.replace('\n', " · ") }
            }
            "read" | "append" | "readExcel" | "readJson" | "readXml" => {
                let s = v.first().map(String::as_str).unwrap_or("");
                if s.is_empty() { "Choose a local file".into() } else { s.into() }
            }
            "dbConnection" => {
                let c = v.first().map(String::as_str).unwrap_or("");
                let m = v.get(1).map(String::as_str).unwrap_or("");
                format!("{}  ·  {}", if c.is_empty() { "Choose a DB connection" } else { c }, m)
            }
            "dbInput" => {
                let c = v.first().map(String::as_str).unwrap_or("");
                let sql = v.get(1).map(String::as_str).unwrap_or("");
                if c.is_empty() {
                    "Choose a DB connection".into()
                } else {
                    format!("{}  ·  {}", c, if sql.trim().is_empty() { "SQL query" } else { sql.trim() })
                }
            }
            "dbOutput" => {
                let c = v.first().map(String::as_str).unwrap_or("");
                let t = v.get(1).map(String::as_str).unwrap_or("");
                format!("{}  →  {}", if c.is_empty() { "Choose a DB connection" } else { c }, t)
            }
            "dbRow" => {
                let c = v.first().map(String::as_str).unwrap_or("");
                let m = v.get(2).map(String::as_str).unwrap_or("");
                format!("{}  ·  {}", if c.is_empty() { "Choose a DB connection" } else { c }, m)
            }
            "write" | "writeJson" => format!(
                "Output\\{}.{}",
                v.first().map(String::as_str).unwrap_or("results"),
                v.get(1).map(|s| s.to_lowercase()).unwrap_or_default()
            ),
            "writeExcel" => format!("Output\\{}.xlsx", v.first().map(String::as_str).unwrap_or("results")),
            "writeXml" => format!("Output\\{}.xml", v.first().map(String::as_str).unwrap_or("results")),
            "log" => "Show rows in the run log".into(),
            "duplicate" => "Copy to each branch".into(),
            "unionRows" => "Append both inputs".into(),
            "joinRows" => format!("{} join  ·  {} = {}", v.get(2).map(String::as_str).unwrap_or(""), v.first().map(String::as_str).unwrap_or(""), v.get(1).map(String::as_str).unwrap_or("")),
            "group" => {
                let m = v.get(1).map(String::as_str).unwrap_or("");
                if m == "Count" {
                    format!("Count by {}", v.first().map(String::as_str).unwrap_or(""))
                } else {
                    format!("{} of {} by {}", m, v.get(2).map(String::as_str).unwrap_or(""), v.first().map(String::as_str).unwrap_or(""))
                }
            }
            "rename" => format!("{}  →  {}", v.first().map(String::as_str).unwrap_or(""), v.get(1).map(String::as_str).unwrap_or("")),
            "limit" => format!("First {} rows", v.first().map(String::as_str).unwrap_or("")),
            "unique" => {
                let k = v.first().map(String::as_str).unwrap_or("");
                if k.is_empty() { "All columns".into() } else { format!("By {}", k) }
            }
            "filter" => {
                let c = v.get(1).map(String::as_str).unwrap_or("");
                if c.ends_with("blank") {
                    format!("{}  {}", v.first().map(String::as_str).unwrap_or(""), c.to_lowercase())
                } else {
                    format!("{}  {}  {}", v.first().map(String::as_str).unwrap_or(""), c.to_lowercase(), v.get(2).map(String::as_str).unwrap_or(""))
                }
            }
            "math" => format!("{}  =  {}  {}  {}", v.get(3).map(String::as_str).unwrap_or(""), v.first().map(String::as_str).unwrap_or(""), v.get(1).map(|s| s.to_lowercase()).unwrap_or_default(), v.get(2).map(String::as_str).unwrap_or("")),
            "add" => format!("{}  ·  {}", v.first().map(String::as_str).unwrap_or(""), v.get(1).map(String::as_str).unwrap_or("")),
            _ => {
                let joined: Vec<&str> = v.iter().map(String::as_str).filter(|s| !s.trim().is_empty()).collect();
                if joined.is_empty() { "Choose settings".into() } else { joined.join("  ·  ") }
            }
        };
        if text.is_ascii() && !text.as_bytes().contains(&b'\r') {
            if text.len() > 64 {
                let mut s = String::with_capacity(66);
                s.push_str(&text[..63]);
                s.push('…');
                s
            } else {
                text
            }
        } else if text.graphemes(true).nth(64).is_some() {
            let mut s: String = text.graphemes(true).take(63).collect();
            s.push('…');
            s
        } else {
            text
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Project {
    pub version: i32,
    pub name: String,
    pub steps: Vec<Step>,
    #[serde(default)]
    pub links: Vec<Link>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

impl Default for Project {
    fn default() -> Self {
        Self {
            version: 2,
            name: "Untitled".to_string(),
            steps: Vec::new(),
            links: Vec::new(),
            context: None,
        }
    }
}

impl Project {
    pub fn example() -> Self {
        let mut s1 = Step::new("sample", &[]);
        s1.x = 60.0; s1.y = 140.0;
        let mut s2 = Step::new("filter", &["Status", "Equals", "Paid"]);
        s2.x = 300.0; s2.y = 140.0;
        let mut s3 = Step::new("group", &["Region", "Sum", "Amount", "Revenue"]);
        s3.x = 540.0; s3.y = 140.0;
        let mut s4 = Step::new("sort", &["Revenue", "Number", "Descending"]);
        s4.x = 780.0; s4.y = 140.0;
        let mut s5 = Step::new("write", &["regional-sales", "CSV"]);
        s5.x = 1020.0; s5.y = 140.0;
        let links = vec![
            Link::new(&s1.key, &s2.key, 0, false),
            Link::new(&s2.key, &s3.key, 0, false),
            Link::new(&s3.key, &s4.key, 0, false),
            Link::new(&s4.key, &s5.key, 0, false),
        ];
        Self {
            version: 2,
            name: "Regional sales".to_string(),
            steps: vec![s1, s2, s3, s4, s5],
            links,
            context: None,
        }
    }

    pub fn branching_example() -> Self {
        let mut s1 = Step::new("sample", &[]);
        s1.x = 60.0; s1.y = 180.0;
        let mut s2 = Step::new("filter", &["Status", "Equals", "${target_status}"]);
        s2.x = 300.0; s2.y = 180.0;
        let mut s3 = Step::new(
            "map",
            &["*\nItem = upper([Item])\nUnitPrice = if([Units] = 0, 0, round([Amount] / [Units], 2))"],
        );
        s3.x = 560.0; s3.y = 90.0;
        let mut s4 = Step::new("group", &["Region", "Sum", "Amount", "PaidRevenue"]);
        s4.x = 820.0; s4.y = 90.0;
        let mut s5 = Step::new("write", &["paid-revenue", "CSV"]);
        s5.x = 1080.0; s5.y = 90.0;
        let mut s6 = Step::new("log", &[]);
        s6.label = Some("Pending review".into());
        s6.x = 560.0; s6.y = 280.0;
        let links = vec![
            Link::new(&s1.key, &s2.key, 0, false),
            Link::new(&s2.key, &s3.key, 0, false),
            Link::new(&s3.key, &s4.key, 0, false),
            Link::new(&s4.key, &s5.key, 0, false),
            Link::new(&s2.key, &s6.key, 0, true),
        ];
        Self {
            version: 2,
            name: "Order split".to_string(),
            steps: vec![s1, s2, s3, s4, s5, s6],
            links,
            context: Some("target_status=Paid".to_string()),
        }
    }

    pub fn ensure_graph(&mut self) -> FlowResult<()> {
        if self.version == 2 {
            return Ok(());
        }
        self.validate()?;
        self.assign_legacy_keys();
        self.links.clear();
        for i in 1..self.steps.len() {
            self.links.push(Link::new(&self.steps[i - 1].key, &self.steps[i].key, 0, false));
        }
        self.version = 2;
        Ok(())
    }

    pub fn assign_legacy_keys(&mut self) {
        let mut seen = AHashSet::new();
        for step in &mut self.steps {
            if !step.key.trim().is_empty() && seen.insert(step.key.clone()) {
                continue;
            }
            step.key = new_key();
            seen.insert(step.key.clone());
        }
    }

    pub fn validate_header(&self) -> FlowResult<()> {
        if (self.version != 1 && self.version != 2) || self.steps.len() > MAX_STEPS {
            return Err(FlowError::invalid("Unsupported project version or too many steps."));
        }
        if self.version == 1 && !self.links.is_empty() {
            return Err(FlowError::invalid("Check the project's connections and version."));
        }
        if let Some(ref ctx) = self.context {
            if (ctx.len() > 1_000_000 && ctx.chars().count() > 1_000_000) || ctx.contains('\0') {
                return Err(FlowError::invalid(
                    "Check the project context. Use up to one million characters without nulls.",
                ));
            }
        }
        check_name(&self.name)?;
        Ok(())
    }

    pub fn validate_step(&self, i: usize) -> FlowResult<()> {
        let step = self
            .steps
            .get(i)
            .ok_or_else(|| FlowError::invalid("A step is missing."))?;
        if self.version == 1 {
            check_layout(step)?;
        }
        let def = require_component(&step.id)?;
        if self.version == 1
            && (def.is_source() != (i == 0)
                || (def.is_output() && i != self.steps.len() - 1)
                || def.input_count() > 1)
        {
            return Err(FlowError::invalid(
                "Start with one source and place any output last.",
            ));
        }
        let fields = if step.id == "dbOutput"
            && step.values.get(2).map(String::as_str) != Some(UPSERT_BY_KEY)
        {
            &def.fields[..5]
        } else {
            def.fields
        };
        if step.values.len() != fields.len() {
            return Err(FlowError::invalid(format!(
                "Unexpected settings for {}.",
                def.name
            )));
        }
        for (j, (value, field)) in step.values.iter().zip(fields.iter()).enumerate() {
            let max_len = if field.kind == "table" { 1_000_000 } else { 512 };
            if value.contains('\0')
                || (value.len() > max_len && value.chars().count() > max_len)
                || (field.kind == "choice" && !field.choices.contains(&value.as_str()))
            {
                return Err(FlowError::invalid(format!(
                    "Check the {} setting in {}.",
                    field.label, def.name
                )));
            }
            if field.kind == "file" && !value.is_empty() {
                check_input_name(value, field.choices)?;
            }
            if field.kind == "connection" && !value.is_empty() {
                check_name(value)?;
            }
            if def.is_writer() && j == 0 && !value.is_empty() {
                check_name(value)?;
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> FlowResult<()> {
        self.validate_header()?;
        for i in 0..self.steps.len() {
            self.validate_step(i)?;
        }
        if self.version == 2 {
            ExecutionGraph::build(self, None).map_err(|(e, _)| e)?;
        }
        Ok(())
    }

    pub fn can_connect(&self, link: &Link) -> Result<(), String> {
        if self.version != 2 {
            return Err("Choose two components in a graph.".into());
        }
        ExecutionGraph::build(self, Some(link))
            .map(|_| ())
            .map_err(|(e, _)| e.to_string())
    }

    pub fn serialize(&self) -> FlowResult<Vec<u8>> {
        self.validate()?;
        serde_json::to_vec_pretty(self).map_err(|e| FlowError::invalid(e.to_string()))
    }

    pub fn deserialize(bytes: &[u8]) -> FlowResult<Self> {
        let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
        let mut project: Project = serde_json::from_slice(slice)
            .map_err(|_| FlowError::invalid("The project file is invalid or incomplete."))?;
        // Older jobs have no schema policy on dbOutput. Never authorize ALTER implicitly.
        for step in &mut project.steps {
            if step.id == "dbOutput" && step.values.len() == 4 {
                step.values.push("Show error".to_string());
            }
        }
        project.validate()?;
        if project.version == 1 {
            project.assign_legacy_keys();
        }
        Ok(project)
    }
}
