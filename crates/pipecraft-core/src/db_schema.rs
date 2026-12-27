use crate::error::{FlowError, FlowResult};
use ahash::AHashMap;

/// The SQL declaration belongs to the result column, even when there are no rows.
/// Never use a provider-supplied type name verbatim in DDL.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbColumnSpec {
    pub col_type: String,
    pub size: i32,
    pub precision: i32,
    pub scale: i32,
    pub nullable: Option<bool>,
}

impl DbColumnSpec {
    pub fn new(
        col_type: impl Into<String>,
        size: i32,
        precision: i32,
        scale: i32,
        nullable: Option<bool>,
    ) -> Self {
        Self {
            col_type: col_type.into(),
            size,
            precision,
            scale,
            nullable,
        }
    }

    pub fn is_variable(&self) -> bool {
        self.col_type == "VARCHAR" || self.col_type == "NVARCHAR"
    }

    pub fn is_character(&self) -> bool {
        self.is_variable() || self.col_type == "CHAR" || self.col_type == "NCHAR"
    }

    pub fn is_scalar(&self) -> bool {
        matches!(
            self.col_type.as_str(),
            "SMALLINT" | "INTEGER" | "BIGINT" | "DECIMAL" | "DATE" | "BOOLEAN"
        )
    }

    pub fn display(&self) -> String {
        if self.is_character() && self.size > 0 {
            return format!("{}({})", self.col_type, self.size);
        }
        if self.is_variable() && self.size == -1 {
            return format!("{}(MAX)", self.col_type);
        }
        if self.is_variable() && self.size == -2 {
            return format!("{} (unbounded)", self.col_type);
        }
        if self.col_type == "DECIMAL" && self.precision > 0 {
            return format!("DECIMAL({},{})", self.precision, self.scale);
        }
        self.col_type.clone()
    }

    /// Normalize raw driver/provider column metadata into a canonical DbColumnSpec.
    pub fn from_metadata(
        raw_type: &str,
        raw_size: Option<i32>,
        raw_precision: i32,
        raw_scale: i32,
        nullable: Option<bool>,
        provider: &str,
    ) -> Self {
        let trimmed = raw_type.trim().to_ascii_uppercase();
        let mut col_type = if trimmed.chars().count() > 512 || trimmed.chars().any(|c| c.is_control())
        {
            "UNKNOWN".to_string()
        } else {
            trimmed
        };
        let mut size = raw_size.unwrap_or(0);
        let mut precision = raw_precision;
        let scale = raw_scale;

        let is_sysname = col_type == "SYSNAME";
        match col_type.as_str() {
            "STRING" => {
                col_type = if size > 0 { "VARCHAR" } else { "TEXT" }.to_string();
            }
            "CHARACTER VARYING" | "VARCHAR2" => col_type = "VARCHAR".to_string(),
            "NVARCHAR2" => col_type = "NVARCHAR".to_string(),
            "NCHAR2" => col_type = "NCHAR".to_string(),
            "CHARACTER" | "BPCHAR" => col_type = "CHAR".to_string(),
            "MEDIUMTEXT" | "LONGTEXT" | "TINYTEXT" | "CLOB" => col_type = "TEXT".to_string(),
            "NCLOB" => col_type = "NTEXT".to_string(),
            "SYSNAME" => {
                col_type = "NVARCHAR".to_string();
                size = 128;
            }
            "INT2" | "INT16" => col_type = "SMALLINT".to_string(),
            "INT4" | "INT32" | "INT" => col_type = "INTEGER".to_string(),
            "INT8" | "INT64" => col_type = "BIGINT".to_string(),
            "BOOL" => col_type = "BOOLEAN".to_string(),
            "BIT" if provider == "SQL Server" => col_type = "BOOLEAN".to_string(),
            "NUMERIC" => col_type = "DECIMAL".to_string(),
            "TIMESTAMP WITHOUT TIME ZONE" => col_type = "TIMESTAMP".to_string(),
            "" => col_type = "UNKNOWN".to_string(),
            _ => {}
        }

        if !is_sysname
            && provider == "SQL Server"
            && (col_type == "VARCHAR" || col_type == "NVARCHAR")
        {
            let max_bounded = if col_type == "NVARCHAR" { 4000 } else { 8000 };
            // SQL Server ODBC reports 0 or >max_bounded for VARCHAR(MAX)/NVARCHAR(MAX)
            if size > max_bounded || raw_size == Some(0) {
                size = -1;
            }
        }
        if provider == "PostgreSQL" && col_type == "VARCHAR" && raw_size == Some(0) {
            size = -2;
        }
        if col_type == "DECIMAL" && (precision > 1000 || scale < 0 || scale > precision) {
            precision = 0;
        }

        Self {
            col_type,
            size,
            precision,
            scale,
            nullable,
        }
    }

    pub fn union(a: Option<&DbColumnSpec>, b: Option<&DbColumnSpec>) -> Option<DbColumnSpec> {
        let (a, b) = (a?, b?);
        if a.col_type != b.col_type {
            return None;
        }
        if a.display() == b.display() {
            return Some(a.clone());
        }
        if !a.is_variable() || a.size == 0 || b.size == 0 {
            return None;
        }
        if a.size < 0 || (b.size > 0 && a.size > b.size) {
            Some(a.clone())
        } else {
            Some(b.clone())
        }
    }
}

/// Target column lookup table preserving PostgreSQL case-sensitivity and
/// case-insensitivity for SQL Server / MySQL / ODBC.
#[derive(Clone, Debug)]
pub struct TargetColumns {
    case_sensitive: bool,
    map: AHashMap<String, DbColumnSpec>,
}

impl TargetColumns {
    pub fn new(provider: &str) -> Self {
        Self {
            case_sensitive: provider == "PostgreSQL",
            map: AHashMap::new(),
        }
    }

    fn key(&self, name: &str) -> String {
        if self.case_sensitive {
            name.to_string()
        } else {
            name.to_lowercase()
        }
    }

    pub fn insert(&mut self, name: &str, spec: DbColumnSpec) -> Result<(), String> {
        let k = self.key(name);
        if self.map.contains_key(&k) {
            return Err(name.to_string());
        }
        self.map.insert(k, spec);
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&DbColumnSpec> {
        self.map.get(&self.key(name))
    }

    pub fn is_case_sensitive(&self) -> bool {
        self.case_sensitive
    }
}

#[derive(Clone, Debug)]
pub struct DbSchemaColumn {
    pub name: String,
    pub previous: Option<String>,
    pub source: String,
    pub target: String,
    pub action: String,
    pub problem: Option<String>,
    pub alter: Option<String>,
    pub null_clause: String,
    pub native_scalar: bool,
}

impl DbSchemaColumn {
    pub fn status(&self, applied: bool) -> String {
        if let Some(ref p) = self.problem {
            return format!("Error · {}", p);
        }
        if !applied {
            return self.action.clone();
        }
        if self.alter.is_some() {
            return "Widened".to_string();
        }
        if self.action == "Accept change" {
            return "Accepted".to_string();
        }
        if self.action == "Omit from insert" {
            return "Omitted".to_string();
        }
        if self.action == "Create" {
            "Created".to_string()
        } else {
            self.action.clone()
        }
    }
}

#[derive(Clone, Debug)]
pub struct DbSchemaReport {
    pub table_name: String,
    pub columns: Vec<DbSchemaColumn>,
    pub applied: bool,
    pub create: bool,
    pub warning: Option<String>,
}

impl DbSchemaReport {
    pub fn new(table_name: impl Into<String>, create: bool) -> Self {
        Self {
            table_name: table_name.into(),
            columns: Vec::new(),
            applied: false,
            create,
            warning: None,
        }
    }

    pub fn error(&self) -> Option<String> {
        self.columns
            .iter()
            .find(|c| c.problem.is_some())
            .map(|first| format!("Schema change · {}. Check the Schema tab.", self.describe(first)))
    }

    pub fn describe(&self, column: &DbSchemaColumn) -> String {
        let previous = match &column.previous {
            Some(prev) if prev != &column.source => format!("{} → ", prev),
            _ => String::new(),
        };
        format!(
            "{}.{} · source {}{}, target {} · {}",
            self.table_name,
            column.name,
            previous,
            column.source,
            column.target,
            column.status(self.applied)
        )
    }
}

pub fn column_type(provider: &str) -> &'static str {
    match provider {
        "SQL Server" => "NVARCHAR(MAX)",
        "MySQL" => "LONGTEXT",
        _ => "TEXT",
    }
}

/// Generate only supported declarations. Undeclared and provider-specific
/// values keep the existing text storage.
pub fn create_type(provider: &str, source: Option<&DbColumnSpec>) -> String {
    let Some(source) = source else {
        return column_type(provider).to_string();
    };
    if provider == "ODBC" {
        return column_type(provider).to_string();
    }
    let mut ty = source.col_type.as_str();
    match ty {
        "SMALLINT" | "INTEGER" | "BIGINT" | "DATE" => return ty.to_string(),
        "BOOLEAN" => {
            if provider == "PostgreSQL" {
                return "BOOLEAN".to_string();
            }
            if provider == "SQL Server" {
                return "BIT".to_string();
            }
            return column_type(provider).to_string();
        }
        "DECIMAL" => {
            if source.precision == 0 && provider == "PostgreSQL" {
                return "DECIMAL".to_string();
            }
            if source.precision > 0
                && source.precision <= 38
                && source.scale >= 0
                && source.scale <= source.precision
                && (provider != "MySQL" || source.scale <= 30)
            {
                return source.display();
            }
            return column_type(provider).to_string();
        }
        _ => {}
    }
    if !source.is_character() || source.size <= 0 {
        return column_type(provider).to_string();
    }
    if provider == "SQL Server" {
        if source.size > 4000 {
            return column_type(provider).to_string();
        }
        let n_ty = match ty {
            "VARCHAR" | "NVARCHAR" => "NVARCHAR",
            "CHAR" | "NCHAR" => "NCHAR",
            _ => return column_type(provider).to_string(),
        };
        return format!("{}({})", n_ty, source.size);
    }
    if provider == "MySQL" {
        // MySQL NVARCHAR/NCHAR maps to legacy 3-byte utf8mb3; always emit VARCHAR/CHAR
        // on a utf8mb4 table, or LONGTEXT when width exceeds safe bounds.
        let base_ty = ty.strip_prefix('N').unwrap_or(ty);
        let max_w = if source.is_variable() { 4000 } else { 255 };
        if source.size > max_w {
            return column_type(provider).to_string();
        }
        return format!("{}({})", base_ty, source.size);
    }
    if provider == "PostgreSQL" && ty.starts_with('N') {
        ty = &ty[1..];
    }
    format!("{}({})", ty, source.size)
}

pub fn compare_schema(
    provider: &str,
    table: &str,
    headers: &[String],
    columns: &[Option<DbColumnSpec>],
    target: Option<&TargetColumns>,
    policy: &str,
) -> FlowResult<DbSchemaReport> {
    if policy != "Show error" && policy != "Override" {
        return Err(FlowError::invalid(
            "Choose Show error or Override for schema changes.",
        ));
    }
    let mut report = DbSchemaReport::new(table, target.is_none());
    for (i, name) in headers.iter().enumerate() {
        let from = columns.get(i).and_then(|c| c.as_ref());
        let mut c = DbSchemaColumn {
            name: name.clone(),
            previous: None,
            source: from
                .map(|s| s.display())
                .unwrap_or_else(|| "Undeclared".to_string()),
            target: String::new(),
            action: String::new(),
            problem: None,
            alter: None,
            null_clause: String::new(),
            native_scalar: false,
        };

        let Some(target_map) = target else {
            c.target = create_type(provider, from);
            c.native_scalar = from.map(|s| s.is_scalar()).unwrap_or(false)
                && c.target != column_type(provider);
            c.action = "Create".to_string();
            report.columns.push(c);
            continue;
        };

        let Some(to) = target_map.get(name) else {
            c.target = "Missing".to_string();
            c.problem = Some("Column missing".to_string());
            report.columns.push(c);
            continue;
        };

        c.target = to.display();
        c.native_scalar = to.is_scalar();

        let Some(from) = from else {
            c.action = "No declaration".to_string();
            report.columns.push(c);
            continue;
        };

        if from.col_type == "UNKNOWN" || to.col_type == "UNKNOWN" {
            c.problem = Some("Type unavailable".to_string());
            report.columns.push(c);
            continue;
        }
        if (from.is_character() && from.size == 0) || (to.is_character() && to.size == 0) {
            c.problem = Some("Unknown width".to_string());
            report.columns.push(c);
            continue;
        }
        if from.display() == to.display() {
            c.action = "Match".to_string();
            report.columns.push(c);
            continue;
        }
        let to_is_unicode_text = matches!(to.col_type.as_str(), "NTEXT" | "NCLOB")
            || (to.col_type == "NVARCHAR" && to.size < 0);
        let to_is_text = matches!(
            to.col_type.as_str(),
            "TEXT" | "TINYTEXT" | "MEDIUMTEXT" | "LONGTEXT" | "CLOB"
        ) && !(provider == "SQL Server" && from.col_type.starts_with('N'));
        if to_is_unicode_text || to_is_text {
            c.action = "Stored as text".to_string();
            report.columns.push(c);
            continue;
        }
        if (from.col_type == "SMALLINT" && (to.col_type == "INTEGER" || to.col_type == "BIGINT"))
            || (from.col_type == "INTEGER" && to.col_type == "BIGINT")
            || (from.col_type == "DECIMAL"
                && to.col_type == "DECIMAL"
                && to.precision == 0
                && provider == "PostgreSQL")
        {
            c.action = "Wider target".to_string();
            report.columns.push(c);
            continue;
        }
        if from.col_type == "DECIMAL"
            && to.col_type == "DECIMAL"
            && from.precision > 0
            && to.precision > 0
            && to.scale >= from.scale
            && to.precision - to.scale >= from.precision - from.scale
        {
            c.action = "Wider target".to_string();
            report.columns.push(c);
            continue;
        }
        let compat_char = from.is_character()
            && to.is_character()
            && (from.col_type == to.col_type
                || ((provider == "PostgreSQL" || provider == "MySQL")
                    && (from.col_type == format!("N{}", to.col_type)
                        || to.col_type == format!("N{}", from.col_type)))
                || to.col_type == format!("N{}", from.col_type));
        if !compat_char {
            c.problem = Some("Type mismatch".to_string());
            report.columns.push(c);
            continue;
        }
        if to.size < 0 || (from.size > 0 && from.size <= to.size) {
            c.action = if from.size == to.size {
                "Compatible".to_string()
            } else {
                "Wider target".to_string()
            };
            report.columns.push(c);
            continue;
        }
        if !to.is_variable() || (provider != "PostgreSQL" && provider != "SQL Server") {
            c.problem = Some("Widen manually".to_string());
            report.columns.push(c);
            continue;
        }
        if policy == "Show error" {
            c.problem = Some("Target too narrow".to_string());
            report.columns.push(c);
            continue;
        }
        if provider == "SQL Server" && to.nullable.is_none() {
            c.problem = Some("Nullability unknown".to_string());
            report.columns.push(c);
            continue;
        }

        // Generate from a whitelist of target types and an integer size only.
        if provider == "PostgreSQL" {
            c.alter = Some(if from.size < 0 {
                "TYPE VARCHAR".to_string()
            } else {
                format!("TYPE VARCHAR({})", from.size)
            });
        } else {
            let max_w = if to.col_type == "NVARCHAR" { 4000 } else { 8000 };
            let width = if from.size < 0 || from.size > max_w {
                "MAX".to_string()
            } else {
                from.size.to_string()
            };
            c.alter = Some(format!("{}({})", to.col_type, width));
            c.null_clause = if to.nullable == Some(true) {
                " NULL".to_string()
            } else {
                " NOT NULL".to_string()
            };
        }
        c.action = "Widen on run".to_string();
        report.columns.push(c);
    }
    Ok(report)
}
