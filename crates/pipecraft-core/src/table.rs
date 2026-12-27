use crate::db_schema::{DbColumnSpec, DbSchemaReport};
use crate::error::{FlowError, FlowResult};
use ahash::AHashSet;
use unicode_segmentation::UnicodeSegmentation;

pub const MAX_COLUMNS: usize = 128;
pub const MAX_ROWS: usize = 100_000;
pub const MAX_CELL: usize = 262_144;
pub const MAX_CELLS: usize = 2_000_000;
pub const MAX_TEXT: usize = 16 * 1024 * 1024;

/// Compact flat UTF-8 arena table.
/// All cell UTF-8 bytes live in a single contiguous `Vec<u8>`, indexed by `Vec<u32>` offsets.
/// Zero per-cell heap allocations and zero GC overhead.
#[derive(Clone, Debug)]
pub struct Table {
    headers: Vec<String>,
    columns: Vec<Option<DbColumnSpec>>,
    data: Vec<u8>,
    offsets: Vec<u32>,
    row_count: usize,
    char_count: usize,
}

impl Table {
    pub fn new<S: AsRef<str>>(raw_headers: &[S]) -> FlowResult<Self> {
        if raw_headers.is_empty() || raw_headers.len() > MAX_COLUMNS {
            return Err(FlowError::invalid("A table must have 1–128 columns."));
        }
        let mut headers = Vec::with_capacity(raw_headers.len());
        let mut seen = AHashSet::with_capacity(raw_headers.len());
        for h in raw_headers {
            let trimmed = h.as_ref().trim();
            if trimmed.is_empty()
                || trimmed.chars().count() > 128
                || trimmed
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{FEFF}'))
            {
                return Err(FlowError::invalid(
                    "Give every column a header of 1–128 characters on one line.",
                ));
            }
            let lower = trimmed.to_ascii_lowercase();
            let key = if trimmed.is_ascii() {
                lower
            } else {
                trimmed.to_lowercase()
            };
            if !seen.insert(key) {
                return Err(FlowError::invalid(
                    "Column names must be unique, including differences in case.",
                ));
            }
            headers.push(trimmed.to_string());
        }
        let mut offsets = Vec::with_capacity(64);
        offsets.push(0);
        let col_len = headers.len();
        Ok(Self {
            headers,
            columns: vec![None; col_len],
            data: Vec::new(),
            offsets,
            row_count: 0,
            char_count: 0,
        })
    }

    pub fn with_capacity<S: AsRef<str>>(
        raw_headers: &[S],
        rows_cap: usize,
        bytes_cap: usize,
    ) -> FlowResult<Self> {
        let mut t = Self::new(raw_headers)?;
        t.reserve(rows_cap, bytes_cap);
        Ok(t)
    }

    pub fn reserve(&mut self, rows_cap: usize, bytes_cap: usize) {
        let cols = self.headers.len();
        self.offsets.reserve(rows_cap.saturating_mul(cols));
        self.data.reserve(bytes_cap);
    }

    #[inline]
    pub fn headers(&self) -> &[String] {
        &self.headers
    }

    #[inline]
    pub fn columns(&self) -> &[Option<DbColumnSpec>] {
        &self.columns
    }

    #[inline]
    pub fn column_spec(&self, col: usize) -> Option<&DbColumnSpec> {
        self.columns.get(col).and_then(|c| c.as_ref())
    }

    pub fn set_column_spec(&mut self, col: usize, spec: Option<DbColumnSpec>) {
        if col < self.columns.len() {
            self.columns[col] = spec;
        }
    }

    pub fn set_columns(&mut self, specs: Vec<Option<DbColumnSpec>>) {
        let len = self.columns.len().min(specs.len());
        for i in 0..len {
            self.columns[i] = specs[i].clone();
        }
    }

    /// Copy declared DB column metadata from `input` for columns whose values survive the step.
    pub fn inherit_columns(&mut self, input: &Table) {
        let len = self.columns.len().min(input.columns.len());
        for i in 0..len {
            self.columns[i] = input.columns[i].clone();
        }
    }

    #[inline]
    pub fn col_count(&self) -> usize {
        self.headers.len()
    }

    #[inline]
    pub fn row_count(&self) -> usize {
        self.row_count
    }

    #[inline]
    pub fn arena_bytes(&self) -> usize {
        self.data.len()
    }

    #[inline]
    pub fn memory_bytes(&self) -> usize {
        let header_bytes: usize = self.headers.iter().map(|s| s.capacity()).sum();
        self.data.capacity()
            + self.offsets.capacity() * std::mem::size_of::<u32>()
            + self.headers.capacity() * std::mem::size_of::<String>()
            + header_bytes
    }

    #[inline]
    pub fn cell(&self, row: usize, col: usize) -> &str {
        let idx = row * self.headers.len() + col;
        let start = self.offsets[idx] as usize;
        let end = self.offsets[idx + 1] as usize;
        // Safety: we only push valid UTF-8 `&str` slices into `self.data`.
        unsafe { std::str::from_utf8_unchecked(&self.data[start..end]) }
    }

    pub fn index_of(&self, header: &str) -> FlowResult<usize> {
        let trimmed = header.trim();
        if trimmed.is_empty() {
            return Err(FlowError::invalid("Choose a column for this step."));
        }
        for (i, h) in self.headers.iter().enumerate() {
            if h.eq_ignore_ascii_case(trimmed)
                || (!(h.is_ascii() && trimmed.is_ascii())
                    && h.to_lowercase() == trimmed.to_lowercase())
            {
                return Ok(i);
            }
        }
        Err(FlowError::invalid(format!(
            "Column “{}” was not found. Check the preceding step.",
            header
        )))
    }

    #[inline]
    fn check_row_limits(&self) -> FlowResult<()> {
        let cols = self.headers.len();
        if self.row_count >= MAX_ROWS || (self.row_count + 1) * cols > MAX_CELLS {
            return Err(FlowError::invalid(
                "Use a smaller table. Each step supports 100,000 rows and 2,000,000 cells.",
            ));
        }
        Ok(())
    }

    #[inline]
    fn push_cell_unchecked(&mut self, value: &str) -> FlowResult<()> {
        let chars = if value.is_ascii() {
            value.len()
        } else {
            value.encode_utf16().count()
        };
        if chars > MAX_CELL || self.char_count + chars > MAX_TEXT {
            return Err(FlowError::invalid(
                "The result is too large. Each step supports 16 million characters and 262,144 per cell.",
            ));
        }
        self.char_count += chars;
        self.data.extend_from_slice(value.as_bytes());
        if self.data.len() > u32::MAX as usize {
            return Err(FlowError::invalid(
                "The result is too large. Each step supports 16 million characters and 262,144 per cell.",
            ));
        }
        self.offsets.push(self.data.len() as u32);
        Ok(())
    }

    pub fn push_row<S: AsRef<str>>(&mut self, cells: &[S]) -> FlowResult<()> {
        let cols = self.headers.len();
        if cells.len() != cols {
            return Err(FlowError::invalid(format!(
                "Record {} has {} fields. Expected {}.",
                self.row_count + 2,
                cells.len(),
                cols
            )));
        }
        self.check_row_limits()?;
        let saved_data = self.data.len();
        let saved_offsets = self.offsets.len();
        let saved_chars = self.char_count;
        for c in cells {
            if let Err(e) = self.push_cell_unchecked(c.as_ref()) {
                self.data.truncate(saved_data);
                self.offsets.truncate(saved_offsets);
                self.char_count = saved_chars;
                return Err(e);
            }
        }
        self.row_count += 1;
        Ok(())
    }

    /// Copy an entire row directly from another table with zero intermediate Vec allocations.
    pub fn push_row_from(&mut self, src: &Table, src_row: usize) -> FlowResult<()> {
        let cols = self.headers.len();
        debug_assert_eq!(cols, src.col_count());
        self.check_row_limits()?;
        let saved_data = self.data.len();
        let saved_offsets = self.offsets.len();
        let saved_chars = self.char_count;
        for c in 0..cols {
            let val = src.cell(src_row, c);
            if let Err(e) = self.push_cell_unchecked(val) {
                self.data.truncate(saved_data);
                self.offsets.truncate(saved_offsets);
                self.char_count = saved_chars;
                return Err(e);
            }
        }
        self.row_count += 1;
        Ok(())
    }

    /// Copy an existing row from `src` and append one extra cell value.
    pub fn push_row_from_plus(&mut self, src: &Table, src_row: usize, extra: &str) -> FlowResult<()> {
        let src_cols = src.col_count();
        debug_assert_eq!(self.headers.len(), src_cols + 1);
        self.check_row_limits()?;
        let saved_data = self.data.len();
        let saved_offsets = self.offsets.len();
        let saved_chars = self.char_count;
        for c in 0..src_cols {
            if let Err(e) = self.push_cell_unchecked(src.cell(src_row, c)) {
                self.data.truncate(saved_data);
                self.offsets.truncate(saved_offsets);
                self.char_count = saved_chars;
                return Err(e);
            }
        }
        if let Err(e) = self.push_cell_unchecked(extra) {
            self.data.truncate(saved_data);
            self.offsets.truncate(saved_offsets);
            self.char_count = saved_chars;
            return Err(e);
        }
        self.row_count += 1;
        Ok(())
    }

    /// Copy an existing row from `src`, replacing column `replace_col` with `replacement`.
    pub fn push_row_from_replace(
        &mut self,
        src: &Table,
        src_row: usize,
        replace_col: usize,
        replacement: &str,
    ) -> FlowResult<()> {
        let cols = self.headers.len();
        debug_assert_eq!(cols, src.col_count());
        self.check_row_limits()?;
        let saved_data = self.data.len();
        let saved_offsets = self.offsets.len();
        let saved_chars = self.char_count;
        for c in 0..cols {
            let val = if c == replace_col {
                replacement
            } else {
                src.cell(src_row, c)
            };
            if let Err(e) = self.push_cell_unchecked(val) {
                self.data.truncate(saved_data);
                self.offsets.truncate(saved_offsets);
                self.char_count = saved_chars;
                return Err(e);
            }
        }
        self.row_count += 1;
        Ok(())
    }

    /// Streaming row writer: reserve a row slot, push cells directly, then commit.
    pub fn start_row(&mut self) -> FlowResult<RowGuard> {
        self.check_row_limits()?;
        Ok(RowGuard {
            saved_data: self.data.len(),
            saved_offsets: self.offsets.len(),
            saved_chars: self.char_count,
            pushed: 0,
        })
    }

    #[inline]
    pub fn push_stream_cell(&mut self, guard: &mut RowGuard, value: &str) -> FlowResult<()> {
        if let Err(e) = self.push_cell_unchecked(value) {
            self.abort_row(guard);
            return Err(e);
        }
        guard.pushed += 1;
        Ok(())
    }

    pub fn finish_row(&mut self, guard: RowGuard) -> FlowResult<()> {
        let cols = self.headers.len();
        if guard.pushed != cols {
            self.data.truncate(guard.saved_data);
            self.offsets.truncate(guard.saved_offsets);
            self.char_count = guard.saved_chars;
            return Err(FlowError::invalid(format!(
                "Record {} has {} fields. Expected {}.",
                self.row_count + 2,
                guard.pushed,
                cols
            )));
        }
        self.row_count += 1;
        Ok(())
    }

    pub fn abort_row(&mut self, guard: &RowGuard) {
        self.data.truncate(guard.saved_data);
        self.offsets.truncate(guard.saved_offsets);
        self.char_count = guard.saved_chars;
    }

    pub fn row_vec(&self, row: usize) -> Vec<String> {
        (0..self.headers.len())
            .map(|c| self.cell(row, c).to_string())
            .collect()
    }
}

pub struct RowGuard {
    saved_data: usize,
    saved_offsets: usize,
    saved_chars: usize,
    pushed: usize,
}

/// Bounded preview snapshot (<=100 rows, <=500 chars/cell, 100k char budget) for the UI.
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub headers: Vec<String>,
    pub columns: Vec<Option<DbColumnSpec>>,
    pub schema: Option<DbSchemaReport>,
    pub total_rows: usize,
    pub rows: Vec<Vec<String>>,
    pub shortened: bool,
}

impl Snapshot {
    pub fn from_table(table: &Table) -> Self {
        Self::from_table_limit(table, 100)
    }

    pub fn from_table_limit(table: &Table, row_limit: usize) -> Self {
        let cols = table.col_count();
        let take = table.row_count().min(row_limit);
        let mut rows = Vec::with_capacity(take);
        let mut budget: isize = 100_000;
        let mut shortened = false;

        for r in 0..take {
            if budget <= 0 {
                break;
            }
            let mut preview = Vec::with_capacity(cols);
            for c in 0..cols {
                let raw = table.cell(r, c);
                let cell = if raw.len() <= 500 {
                    raw.to_string()
                } else if raw.is_ascii() && !raw.as_bytes().contains(&b'\r') {
                    shortened = true;
                    let mut s = String::with_capacity(503);
                    s.push_str(&raw[..500]);
                    s.push('…');
                    s
                } else if raw.graphemes(true).nth(500).is_some() {
                    shortened = true;
                    let mut s: String = raw.graphemes(true).take(500).collect();
                    s.push('…');
                    s
                } else {
                    raw.to_string()
                };
                let cell_chars = if cell.is_ascii() {
                    cell.len()
                } else {
                    cell.chars().count()
                };
                budget -= cell_chars as isize;
                preview.push(cell);
            }
            rows.push(preview);
        }

        Self {
            headers: table.headers().to_vec(),
            columns: table.columns().to_vec(),
            schema: None,
            total_rows: table.row_count(),
            rows,
            shortened,
        }
    }

    pub fn schema_preview(&self) -> Self {
        if let Some(ref report) = self.schema {
            let has_history = report.columns.iter().any(|c| c.previous.is_some());
            let target_hdr = if report.create {
                "New target"
            } else if report.applied {
                "Target before run"
            } else {
                "Target type"
            };
            let headers = if has_history {
                vec![
                    "Column".into(),
                    "Last source".into(),
                    "Source type".into(),
                    target_hdr.into(),
                    "Action".into(),
                ]
            } else {
                vec![
                    "Column".into(),
                    "Source type".into(),
                    target_hdr.into(),
                    "Action".into(),
                ]
            };
            let rows: Vec<Vec<String>> = report
                .columns
                .iter()
                .map(|c| {
                    let status = c.status(report.applied);
                    if has_history {
                        vec![
                            c.name.clone(),
                            c.previous.clone().unwrap_or_else(|| "—".into()),
                            c.source.clone(),
                            c.target.clone(),
                            status,
                        ]
                    } else {
                        vec![c.name.clone(), c.source.clone(), c.target.clone(), status]
                    }
                })
                .collect();
            let total_rows = rows.len();
            return Self {
                headers,
                columns: Vec::new(),
                schema: None,
                total_rows,
                rows,
                shortened: false,
            };
        }

        let declared = self.columns.iter().any(|c| c.is_some());
        let mut rows = Vec::with_capacity(self.headers.len());
        for (c, header) in self.headers.iter().enumerate() {
            let mut non_blank = Vec::new();
            for row in &self.rows {
                let v = row[c].trim();
                if !v.is_empty() {
                    non_blank.push(v);
                }
            }
            let kind = if non_blank.is_empty() {
                "Unknown"
            } else if non_blank.iter().all(|x| parse_strict_decimal(x).is_some()) {
                "Number"
            } else if non_blank
                .iter()
                .all(|x| x.eq_ignore_ascii_case("true") || x.eq_ignore_ascii_case("false"))
            {
                "Boolean"
            } else {
                "Text"
            };
            let blanks = self.rows.len() - non_blank.len();
            let example = non_blank.first().copied().unwrap_or("").to_string();
            if declared {
                let decl = self
                    .columns
                    .get(c)
                    .and_then(|s| s.as_ref())
                    .map(|s| s.display())
                    .unwrap_or_else(|| "—".to_string());
                rows.push(vec![
                    header.clone(),
                    decl,
                    kind.to_string(),
                    blanks.to_string(),
                    example,
                ]);
            } else {
                rows.push(vec![
                    header.clone(),
                    kind.to_string(),
                    blanks.to_string(),
                    example,
                ]);
            }
        }
        let headers = if declared {
            vec![
                "Column".into(),
                "Declared type".into(),
                "Sample type".into(),
                "Blank cells".into(),
                "Example".into(),
            ]
        } else {
            vec![
                "Column".into(),
                "Sample type".into(),
                "Blank cells".into(),
                "Example".into(),
            ]
        };
        Self {
            headers,
            columns: Vec::new(),
            schema: None,
            total_rows: rows.len(),
            rows,
            shortened: false,
        }
    }
}

/// Strict Flow-Local decimal parsing: optional leading +/- and decimal point, invariant culture.
pub fn parse_strict_decimal(s: &str) -> Option<rust_decimal::Decimal> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    let bytes = t.as_bytes();
    let mut i = 0;
    if bytes[i] == b'+' || bytes[i] == b'-' {
        i += 1;
    }
    let mut digits = 0usize;
    let mut saw_dot = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_digit() {
            digits += 1;
        } else if b == b'.' && !saw_dot {
            saw_dot = true;
        } else {
            return None;
        }
        i += 1;
    }
    if digits == 0 {
        return None;
    }
    t.parse::<rust_decimal::Decimal>().ok()
}

pub fn format_decimal(d: rust_decimal::Decimal) -> String {
    let norm = d.normalize();
    if norm.is_zero() {
        return "0".to_string();
    }
    norm.to_string()
}
