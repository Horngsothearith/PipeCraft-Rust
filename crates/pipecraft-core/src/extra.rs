use crate::db_schema::DbColumnSpec;
use crate::delimited;
use crate::engine::number;
use crate::error::{CancelFlag, FlowError, FlowResult};
use crate::project::Step;
use crate::table::{format_decimal, parse_strict_decimal, Table, MAX_CELL, MAX_COLUMNS, MAX_ROWS};
use ahash::AHashMap;
use rayon::prelude::*;
use rust_decimal::prelude::ToPrimitive;
use rust_decimal::{Decimal, RoundingStrategy};
use std::borrow::Cow;
use unicode_segmentation::UnicodeSegmentation;

pub const MAP_HELP: &str =
    "One output = expression per line. * keeps all inputs. Reuse a name to replace it.\n\
    [Column] reads the original row. Double ] inside a name. Quote text with ' or \" and double the quote to escape it.\n\n\
    Try this with Sample orders\n\
    *\nItem = upper(trim([Item]))\nPrice = if([Units] = 0, 0, round([Amount] / [Units], 2))\n\n\
    Cast   int(x)  bigint(x)  decimal(x, scale)  text(x) / string(x)  date(x, fmt)  formatdate(x, fmt)  bool(x)  cast(x, 'int')\n\
    Numbers   +  -  *  /  %   number(x)  abs(x)  round(x, digits)  min(a,b)  max(a,b)  row()\n\
    Text   &  concat(a,b,…)  trim(x)  upper(x)  lower(x)  length(x)  left(x,n)  right(x,n)  substring(x,start,n) from 1\n\
    Tests   =  !=  <  <=  >  >=  &&  ||  !   isblank(x)  isnumber(x)  contains(x,y)  startswith(x,y)  endswith(x,y)\n\
    Choose   if(test,yes,no) checks only the selected branch. coalesce(a,b,…) returns the first nonblank value.";

pub fn column_reference(header: &str) -> String {
    format!("[{}]", header.replace(']', "]]"))
}

pub fn execute_extra(
    data: Option<&Table>,
    step: &Step,
    rejected: Option<&mut Table>,
    cancel: &CancelFlag,
) -> FlowResult<Table> {
    cancel.check()?;
    let v = &step.values;
    if step.id == "generate" {
        return exec_generate(v, cancel);
    }
    let d = data.ok_or_else(|| FlowError::invalid("Connect an input to this step."))?;
    match step.id.as_str() {
        "map" => exec_map(d, &v[0], cancel),
        "sampleRows" => exec_sample(d, v, cancel),
        "normalize" => exec_normalize(d, v, cancel),
        "denormalize" => exec_denormalize(d, v, cancel),
        "pivot" => exec_pivot(d, v, cancel),
        "unpivot" => exec_unpivot(d, v, cancel),
        "parseFields" => exec_parse_fields(d, v, cancel),
        "validate" => exec_validate(d, v, rejected, cancel),
        "runningTotal" => exec_running_total(d, v, cancel),
        _ => Err(FlowError::invalid("Unknown component.")),
    }
}

fn parse_count(text: &str, max: usize, name: &str) -> FlowResult<usize> {
    let trimmed = text.trim();
    let count: usize = trimmed.parse().map_err(|_| {
        FlowError::invalid(format!("Enter a whole {} from 0 to {}.", name, max))
    })?;
    if count > max {
        return Err(FlowError::invalid(format!(
            "Enter a whole {} from 0 to {}.",
            name, max
        )));
    }
    Ok(count)
}

fn row_err(row: usize, err: FlowError) -> FlowError {
    match err {
        FlowError::Overflow => FlowError::invalid(format!(
            "Row {} · Number out of decimal range.",
            row + 1
        )),
        FlowError::Canceled => FlowError::Canceled,
        other => FlowError::invalid(format!("Row {} · {}", row + 1, other)),
    }
}

fn exec_generate(v: &[String], cancel: &CancelFlag) -> FlowResult<Table> {
    let count = parse_count(&v[0], MAX_ROWS, "row count")?;
    let mut out = Table::with_capacity(&[v[1].as_str()], count, count * 8)?;
    let mut val = number(&v[2])?;
    let inc = number(&v[3])?;
    for i in 0..count {
        if (i & 255) == 0 {
            cancel.check()?;
        }
        if i > 0 {
            val = val.checked_add(inc).ok_or_else(|| row_err(i, FlowError::Overflow))?;
        }
        out.push_row(&[format_decimal(val)])?;
    }
    Ok(out)
}

// Reproducible LCG/SplitMix-free deterministic PRNG for sampleRows.
struct SimpleRng(u64);
impl SimpleRng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407))
    }
    fn next_usize(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((self.0 >> 16) as usize) % bound
    }
}

fn exec_sample(data: &Table, v: &[String], cancel: &CancelFlag) -> FlowResult<Table> {
    let mut need = parse_count(&v[0], MAX_ROWS, "row count")?.min(data.row_count());
    let seed = parse_count(&v[1], i32::MAX as usize, "seed")? as u64;
    let mut rng = SimpleRng::new(seed);
    let mut out = Table::with_capacity(data.headers(), need, need * data.col_count() * 8)?;
    out.inherit_columns(data);
    let n = data.row_count();
    for i in 0..n {
        if need == 0 {
            break;
        }
        if (i & 255) == 0 {
            cancel.check()?;
        }
        if rng.next_usize(n - i) >= need {
            continue;
        }
        out.push_row_from(data, i)?;
        need -= 1;
    }
    Ok(out)
}

fn valid_calendar_date(y: i32, m: u32, d: u32) -> bool {
    if !(1..=9999).contains(&y) || !(1..=12).contains(&m) || d == 0 {
        return false;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
    let max_d = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if leap { 29 } else { 28 },
        _ => return false,
    };
    d <= max_d
}

fn is_valid_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let Ok(y) = s[0..4].parse::<i32>() else { return false };
    let Ok(m) = s[5..7].parse::<u32>() else { return false };
    let Ok(d) = s[8..10].parse::<u32>() else { return false };
    valid_calendar_date(y, m, d)
}

fn parse_digits_n(bytes: &[u8], pos: &mut usize, min_len: usize, max_len: usize) -> Option<u32> {
    let start = *pos;
    while *pos < bytes.len() && (*pos - start) < max_len && bytes[*pos].is_ascii_digit() {
        *pos += 1;
    }
    let len = *pos - start;
    if len < min_len {
        return None;
    }
    let s = std::str::from_utf8(&bytes[start..*pos]).ok()?;
    s.parse::<u32>().ok()
}

fn parse_date_with_pattern(s: &str, pattern: &str) -> FlowResult<(i32, u32, u32)> {
    let pat = pattern.trim().as_bytes();
    let val = s.as_bytes();
    if pat.is_empty() {
        return Err(FlowError::invalid("Enter a date format such as 'DD/MM/YYYY' or 'YYYY-MM-DD'."));
    }
    let (mut pi, mut vi) = (0usize, 0usize);
    let (mut year, mut month, mut day): (Option<i32>, Option<u32>, Option<u32>) = (None, None, None);
    while pi < pat.len() {
        let rem = pat.len() - pi;
        if rem >= 4 && pat[pi..pi + 4].eq_ignore_ascii_case(b"YYYY") {
            let y = parse_digits_n(val, &mut vi, 4, 4)
                .ok_or_else(|| FlowError::invalid(format!("Cannot parse date '{}' with format '{}'.", s, pattern)))?;
            year = Some(y as i32);
            pi += 4;
        } else if rem >= 2 && pat[pi..pi + 2].eq_ignore_ascii_case(b"YY") {
            let y = parse_digits_n(val, &mut vi, 2, 2)
                .ok_or_else(|| FlowError::invalid(format!("Cannot parse date '{}' with format '{}'.", s, pattern)))?;
            year = Some(if y <= 69 { 2000 + y as i32 } else { 1900 + y as i32 });
            pi += 2;
        } else if rem >= 2 && pat[pi..pi + 2].eq_ignore_ascii_case(b"MM") {
            let m = parse_digits_n(val, &mut vi, 1, 2)
                .ok_or_else(|| FlowError::invalid(format!("Cannot parse date '{}' with format '{}'.", s, pattern)))?;
            month = Some(m);
            pi += 2;
        } else if pat[pi].eq_ignore_ascii_case(&b'M') {
            let m = parse_digits_n(val, &mut vi, 1, 2)
                .ok_or_else(|| FlowError::invalid(format!("Cannot parse date '{}' with format '{}'.", s, pattern)))?;
            month = Some(m);
            pi += 1;
        } else if rem >= 2 && pat[pi..pi + 2].eq_ignore_ascii_case(b"DD") {
            let d = parse_digits_n(val, &mut vi, 1, 2)
                .ok_or_else(|| FlowError::invalid(format!("Cannot parse date '{}' with format '{}'.", s, pattern)))?;
            day = Some(d);
            pi += 2;
        } else if pat[pi].eq_ignore_ascii_case(&b'D') {
            let d = parse_digits_n(val, &mut vi, 1, 2)
                .ok_or_else(|| FlowError::invalid(format!("Cannot parse date '{}' with format '{}'.", s, pattern)))?;
            day = Some(d);
            pi += 1;
        } else if vi < val.len() && val[vi] == pat[pi] {
            pi += 1;
            vi += 1;
        } else {
            return Err(FlowError::invalid(format!(
                "Cannot parse date '{}' with format '{}'.",
                s, pattern
            )));
        }
    }
    // Allow trailing time component after whitespace or 'T' (e.g., "26/12/2026 14:30:00").
    if vi < val.len() && val[vi] != b' ' && val[vi] != b'T' && val[vi] != b't' {
        return Err(FlowError::invalid(format!(
            "Cannot parse date '{}' with format '{}'.",
            s, pattern
        )));
    }
    let (Some(y), Some(m), Some(d)) = (year, month, day) else {
        return Err(FlowError::invalid(
            "Date format must include YYYY (or YY), MM, and DD.",
        ));
    };
    if !valid_calendar_date(y, m, d) {
        return Err(FlowError::invalid(format!("Invalid calendar date '{}'.", s)));
    }
    Ok((y, m, d))
}

fn parse_date_parts(raw: &str, format: Option<&str>) -> FlowResult<Option<(i32, u32, u32)>> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(None);
    }
    if let Some(fmt) = format {
        return parse_date_with_pattern(s, fmt).map(Some);
    }
    let b = s.as_bytes();
    // Unambiguous ISO date or timestamp: YYYY-MM-DD[ T...] or YYYY/MM/DD[ T...]
    if b.len() >= 10
        && (b[4] == b'-' || b[4] == b'/')
        && b[7] == b[4]
        && (b.len() == 10 || b[10] == b' ' || b[10] == b'T' || b[10] == b't')
        && b[0..4].iter().all(|c| c.is_ascii_digit())
        && b[5..7].iter().all(|c| c.is_ascii_digit())
        && b[8..10].iter().all(|c| c.is_ascii_digit())
    {
        let y = s[0..4].parse::<i32>().unwrap();
        let m = s[5..7].parse::<u32>().unwrap();
        let d = s[8..10].parse::<u32>().unwrap();
        if valid_calendar_date(y, m, d) {
            return Ok(Some((y, m, d)));
        }
        return Err(FlowError::invalid(format!("Invalid calendar date '{}'.", s)));
    }
    // Unambiguous compact ISO date: YYYYMMDD
    if b.len() == 8 && b.iter().all(|c| c.is_ascii_digit()) {
        let y = s[0..4].parse::<i32>().unwrap();
        let m = s[4..6].parse::<u32>().unwrap();
        let d = s[6..8].parse::<u32>().unwrap();
        if valid_calendar_date(y, m, d) {
            return Ok(Some((y, m, d)));
        }
        return Err(FlowError::invalid(format!("Invalid calendar date '{}'.", s)));
    }
    Err(FlowError::invalid(format!(
        "Cannot cast '{}' to date. Use date(value, 'DD/MM/YYYY') or 'MM/DD/YYYY' for non-ISO dates.",
        s
    )))
}

fn format_date_parts((y, m, d): (i32, u32, u32), pattern: &str) -> FlowResult<String> {
    let pat = pattern.trim().as_bytes();
    if pat.is_empty() {
        return Err(FlowError::invalid("Enter a date format such as 'YYYY-MM-DD' or 'DD/MM/YYYY'."));
    }
    let mut out = String::with_capacity(pat.len() + 4);
    let mut pi = 0usize;
    while pi < pat.len() {
        let rem = pat.len() - pi;
        if rem >= 4 && pat[pi..pi + 4].eq_ignore_ascii_case(b"YYYY") {
            out.push_str(&format!("{:04}", y));
            pi += 4;
        } else if rem >= 2 && pat[pi..pi + 2].eq_ignore_ascii_case(b"YY") {
            out.push_str(&format!("{:02}", y % 100));
            pi += 2;
        } else if rem >= 2 && pat[pi..pi + 2].eq_ignore_ascii_case(b"MM") {
            out.push_str(&format!("{:02}", m));
            pi += 2;
        } else if pat[pi].eq_ignore_ascii_case(&b'M') {
            out.push_str(&m.to_string());
            pi += 1;
        } else if rem >= 2 && pat[pi..pi + 2].eq_ignore_ascii_case(b"DD") {
            out.push_str(&format!("{:02}", d));
            pi += 2;
        } else if pat[pi].eq_ignore_ascii_case(&b'D') {
            out.push_str(&d.to_string());
            pi += 1;
        } else {
            let ch = pattern.trim()[pi..].chars().next().unwrap();
            out.push(ch);
            pi += ch.len_utf8();
        }
    }
    Ok(out)
}

fn parse_bool_cast(raw: &str) -> FlowResult<Option<bool>> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(None);
    }
    match s.to_ascii_lowercase().as_str() {
        "true" | "1" | "t" | "yes" | "y" => Ok(Some(true)),
        "false" | "0" | "f" | "no" | "n" => Ok(Some(false)),
        _ => Err(FlowError::invalid(format!(
            "Cannot cast '{}' to boolean. Expected true/false, 1/0, or yes/no.",
            s
        ))),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CastType {
    Int,
    BigInt,
    Decimal,
    Text,
    Date,
    Bool,
}

impl CastType {
    fn parse(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "int" | "integer" | "int4" | "int32" => Some(Self::Int),
            "bigint" | "int8" | "int64" => Some(Self::BigInt),
            "decimal" | "numeric" | "number" | "dec" => Some(Self::Decimal),
            "text" | "string" | "str" | "varchar" | "char" => Some(Self::Text),
            "date" => Some(Self::Date),
            "bool" | "boolean" | "bit" => Some(Self::Bool),
            _ => None,
        }
    }

    fn schema_spec(self) -> Option<DbColumnSpec> {
        match self {
            Self::Int => Some(DbColumnSpec::new("INTEGER", 10, 10, 0, Some(true))),
            Self::BigInt => Some(DbColumnSpec::new("BIGINT", 19, 19, 0, Some(true))),
            Self::Decimal => Some(DbColumnSpec::new("DECIMAL", 0, 0, 0, Some(true))),
            // Leave text/string undeclared so DB Output accepts TEXT, VARCHAR(n), CHAR(n),
            // and still creates TEXT / NVARCHAR(MAX) / LONGTEXT when creating a missing table.
            Self::Text => None,
            Self::Date => Some(DbColumnSpec::new("DATE", 10, 0, 0, Some(true))),
            Self::Bool => Some(DbColumnSpec::new("BOOLEAN", 1, 0, 0, Some(true))),
        }
    }
}

fn exec_validate(
    data: &Table,
    v: &[String],
    mut rejected: Option<&mut Table>,
    cancel: &CancelFlag,
) -> FlowResult<Table> {
    let col = data.index_of(&v[0])?;
    let rule = v[1].as_str();
    let action = v[2].as_str();
    let mut out = Table::with_capacity(data.headers(), data.row_count(), data.arena_bytes())?;
    out.inherit_columns(data);
    for r in 0..data.row_count() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        let cell = data.cell(r, col).trim();
        let valid = match rule {
            "Not blank" => !cell.is_empty(),
            "Number" => parse_strict_decimal(cell).is_some(),
            "Whole number" => parse_strict_decimal(cell)
                .map(|n| n == n.trunc())
                .unwrap_or(false),
            "Date (yyyy-MM-dd)" => is_valid_iso_date(cell),
            "Boolean" => cell.eq_ignore_ascii_case("true") || cell.eq_ignore_ascii_case("false"),
            _ => return Err(FlowError::invalid("Unknown validation rule.")),
        };
        if !valid && action == "Stop on error" {
            return Err(FlowError::invalid(format!(
                "Row {} · {} failed validation ({}).",
                r + 1,
                v[0],
                rule
            )));
        }
        if valid == (action != "Keep invalid") {
            out.push_row_from(data, r)?;
        } else if let Some(ref mut rej) = rejected {
            rej.push_row_from(data, r)?;
        }
    }
    Ok(out)
}

fn exec_running_total(data: &Table, v: &[String], cancel: &CancelFlag) -> FlowResult<Table> {
    let col = data.index_of(&v[0])?;
    let key = if v[2].is_empty() {
        None
    } else {
        Some(data.index_of(&v[2])?)
    };
    let mut hdrs = data.headers().to_vec();
    hdrs.push(v[1].clone());
    let mut out = Table::with_capacity(&hdrs, data.row_count(), data.arena_bytes() + data.row_count() * 10)?;
    out.inherit_columns(data);
    let mut totals: AHashMap<&str, Decimal> = AHashMap::new();
    for r in 0..data.row_count() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        let grp = match key {
            Some(k) => data.cell(r, k),
            None => "",
        };
        let n = number(data.cell(r, col)).map_err(|e| row_err(r, e))?;
        let entry = totals.entry(grp).or_insert(Decimal::ZERO);
        *entry = entry
            .checked_add(n)
            .ok_or_else(|| row_err(r, FlowError::Overflow))?;
        out.push_row_from_plus(data, r, &format_decimal(*entry))?;
    }
    Ok(out)
}

fn exec_parse_fields(data: &Table, v: &[String], cancel: &CancelFlag) -> FlowResult<Table> {
    let col = data.index_of(&v[0])?;
    let sep = match v[1].as_str() {
        "Tab" => b'\t',
        "Semicolon" => b';',
        "Pipe" => b'|',
        _ => b',',
    };
    if v[2].contains('\r') || v[2].contains('\n') {
        return Err(FlowError::invalid("Enter column names on one line."));
    }
    let parsed_names = delimited::parse(&v[2], b',', cancel)?;
    let add_cols = parsed_names.col_count();
    let mut hdrs = data.headers().to_vec();
    hdrs.extend(parsed_names.headers().iter().cloned());

    let mut out = Table::with_capacity(&hdrs, data.row_count(), data.arena_bytes() * 2)?;
    out.inherit_columns(data);
    let base_cols = data.col_count();
    let mut fields: Vec<Cow<'_, str>> = Vec::with_capacity(add_cols);
    for r in 0..data.row_count() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        delimited::parse_single_record(data.cell(r, col), sep, add_cols, &mut fields)
            .map_err(|e| row_err(r, e))?;
        let mut g = out.start_row()?;
        for c in 0..base_cols {
            out.push_stream_cell(&mut g, data.cell(r, c))?;
        }
        for f in &fields {
            out.push_stream_cell(&mut g, f.as_ref())?;
        }
        out.finish_row(g)?;
    }
    Ok(out)
}

fn exec_normalize(data: &Table, v: &[String], cancel: &CancelFlag) -> FlowResult<Table> {
    let col = data.index_of(&v[0])?;
    if v[1].is_empty() {
        return Err(FlowError::invalid("Enter a separator."));
    }
    let sep = v[1].as_str();
    let skip_blanks = v[2] == "Skip blanks";
    let mut out = Table::with_capacity(data.headers(), data.row_count(), data.arena_bytes())?;
    out.inherit_columns(data);
    out.set_column_spec(col, None);
    for r in 0..data.row_count() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        for item in data.cell(r, col).split(sep) {
            if !skip_blanks || !item.trim().is_empty() {
                out.push_row_from_replace(data, r, col, item)?;
            }
        }
    }
    Ok(out)
}

fn group_rows<'a>(
    data: &'a Table,
    key_col: usize,
    cancel: &CancelFlag,
) -> FlowResult<Vec<Vec<usize>>> {
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut index: AHashMap<&'a str, usize> = AHashMap::new();
    for r in 0..data.row_count() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        let k = data.cell(r, key_col);
        if let Some(&gi) = index.get(k) {
            groups[gi].push(r);
        } else {
            let gi = groups.len();
            index.insert(k, gi);
            groups.push(vec![r]);
        }
    }
    Ok(groups)
}

fn exec_denormalize(data: &Table, v: &[String], cancel: &CancelFlag) -> FlowResult<Table> {
    let key = data.index_of(&v[0])?;
    let val = data.index_of(&v[1])?;
    let sep = v[2].as_str();
    let mut out = Table::new(&[data.headers()[key].as_str(), v[3].as_str()])?;
    out.set_column_spec(0, data.column_spec(key).cloned());
    let groups = group_rows(data, key, cancel)?;
    out.reserve(groups.len(), data.arena_bytes());
    let mut text = String::new();
    for g in groups {
        text.clear();
        for (i, &r) in g.iter().enumerate() {
            if (i & 255) == 0 {
                cancel.check()?;
            }
            if i > 0 {
                text.push_str(sep);
            }
            text.push_str(data.cell(r, val));
            if text.len() > MAX_CELL && text.encode_utf16().count() > MAX_CELL {
                return Err(FlowError::invalid("A field exceeds 262,144 characters."));
            }
        }
        out.push_row(&[data.cell(g[0], key), &text])?;
    }
    Ok(out)
}

fn exec_unpivot(data: &Table, v: &[String], cancel: &CancelFlag) -> FlowResult<Table> {
    let key = data.index_of(&v[0])?;
    if data.col_count() == 1 {
        return Err(FlowError::invalid(
            "Choose input with a key and at least one other column.",
        ));
    }
    let mut out = Table::with_capacity(
        &[data.headers()[key].as_str(), v[1].as_str(), v[2].as_str()],
        data.row_count() * (data.col_count() - 1),
        data.arena_bytes() * 2,
    )?;
    out.set_column_spec(0, data.column_spec(key).cloned());
    let headers = data.headers();
    for r in 0..data.row_count() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        let k = data.cell(r, key);
        for c in 0..data.col_count() {
            if c != key {
                out.push_row(&[k, headers[c].as_str(), data.cell(r, c)])?;
            }
        }
    }
    Ok(out)
}

fn exec_pivot(data: &Table, v: &[String], cancel: &CancelFlag) -> FlowResult<Table> {
    let mode = v[3].as_str();
    let key = data.index_of(&v[0])?;
    let name_col = data.index_of(&v[1])?;
    let val_col = if mode == "Count" {
        None
    } else {
        Some(data.index_of(&v[2])?)
    };

    let mut headers = vec![data.headers()[key].clone()];
    let mut lookup: AHashMap<&str, usize> = AHashMap::new();
    for r in 0..data.row_count() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        let n = data.cell(r, name_col);
        if lookup.contains_key(n) {
            continue;
        }
        if headers.len() == MAX_COLUMNS {
            return Err(FlowError::invalid("Pivot supports up to 127 unique names."));
        }
        lookup.insert(n, headers.len());
        headers.push(n.to_string());
    }

    let mut out = Table::new(&headers)?;
    out.set_column_spec(0, data.column_spec(key).cloned());
    let width = headers.len();
    let groups = group_rows(data, key, cancel)?;
    out.reserve(groups.len(), groups.len() * width * 8);

    match mode {
        "Sum" => {
            let vc = val_col.unwrap();
            let mut sums = vec![Decimal::ZERO; width];
            let mut seen = vec![false; width];
            for g in groups {
                sums.fill(Decimal::ZERO);
                seen.fill(false);
                for &r in &g {
                    let j = lookup[data.cell(r, name_col)];
                    let n = number(data.cell(r, vc))?;
                    sums[j] = sums[j].checked_add(n).ok_or(FlowError::Overflow)?;
                    seen[j] = true;
                }
                let mut guard = out.start_row()?;
                out.push_stream_cell(&mut guard, data.cell(g[0], key))?;
                for j in 1..width {
                    if seen[j] {
                        out.push_stream_cell(&mut guard, &format_decimal(sums[j]))?;
                    } else {
                        out.push_stream_cell(&mut guard, "")?;
                    }
                }
                out.finish_row(guard)?;
            }
        }
        "Count" => {
            let mut counts = vec![0usize; width];
            for g in groups {
                counts.fill(0);
                for &r in &g {
                    counts[lookup[data.cell(r, name_col)]] += 1;
                }
                let mut guard = out.start_row()?;
                out.push_stream_cell(&mut guard, data.cell(g[0], key))?;
                for &cnt in &counts[1..width] {
                    if cnt > 0 {
                        out.push_stream_cell(&mut guard, &cnt.to_string())?;
                    } else {
                        out.push_stream_cell(&mut guard, "")?;
                    }
                }
                out.finish_row(guard)?;
            }
        }
        _ => {
            let vc = val_col.unwrap();
            let mut cells: Vec<Option<&str>> = vec![None; width];
            for g in groups {
                cells.fill(None);
                for &r in &g {
                    let j = lookup[data.cell(r, name_col)];
                    let val = data.cell(r, vc);
                    match mode {
                        "First" => {
                            if cells[j].is_none() {
                                cells[j] = Some(val);
                            }
                        }
                        "Last" => cells[j] = Some(val),
                        _ => {
                            if cells[j].is_some() {
                                return Err(FlowError::invalid(
                                    "Duplicate key and name in pivot. Choose how to combine duplicates.",
                                ));
                            }
                            cells[j] = Some(val);
                        }
                    }
                }
                let mut guard = out.start_row()?;
                out.push_stream_cell(&mut guard, data.cell(g[0], key))?;
                for &c in &cells[1..width] {
                    out.push_stream_cell(&mut guard, c.unwrap_or(""))?;
                }
                out.finish_row(guard)?;
            }
        }
    }
    Ok(out)
}

// =========================================================================
// Compiled Map Expression Evaluator (with rayon parallel row execution!)
// =========================================================================

#[derive(Clone, Debug)]
enum Val<'a> {
    Num(Decimal),
    Str(Cow<'a, str>),
}

impl<'a> Val<'a> {
    fn as_text(&self) -> Cow<'a, str> {
        match self {
            Val::Num(d) => Cow::Owned(format_decimal(*d)),
            Val::Str(s) => s.clone(),
        }
    }
    fn as_decimal(&self) -> FlowResult<Decimal> {
        match self {
            Val::Num(d) => Ok(*d),
            Val::Str(s) => number(s.as_ref()),
        }
    }
    fn as_bool(&self) -> FlowResult<bool> {
        let t = self.as_text();
        let trimmed = t.trim();
        if trimmed.eq_ignore_ascii_case("true") {
            Ok(true)
        } else if trimmed.eq_ignore_ascii_case("false") {
            Ok(false)
        } else {
            Err(FlowError::invalid(
                "Expected true, false or a comparison.",
            ))
        }
    }
    fn as_int(&self, min: i32, max: i32) -> FlowResult<i32> {
        let d = self.as_decimal()?;
        if d < Decimal::from(min) || d > Decimal::from(max) || d != d.trunc() {
            return Err(FlowError::invalid(format!(
                "Expected a whole number from {} to {}.",
                min, max
            )));
        }
        d.to_i32().ok_or_else(|| {
            FlowError::invalid(format!("Expected a whole number from {} to {}.", min, max))
        })
    }
    fn from_bool(b: bool) -> Self {
        Val::Str(Cow::Borrowed(if b { "true" } else { "false" }))
    }
}

#[derive(Clone, Debug)]
enum Expr {
    Column(usize),
    LitStr(String),
    LitNum(Decimal),
    RowNum,
    Concat(Vec<Expr>),
    Coalesce(Vec<Expr>),
    If(Box<Expr>, Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Negate(Box<Expr>),
    ToNumber(Box<Expr>),
    Cast(Box<Expr>, CastType),
    CastDecimal(Box<Expr>, Option<Box<Expr>>),
    CastDate(Box<Expr>, Option<Box<Expr>>),
    FormatDate(Box<Expr>, Box<Expr>),
    Abs(Box<Expr>),
    Round(Box<Expr>, Option<Box<Expr>>),
    IsBlank(Box<Expr>),
    IsNumber(Box<Expr>),
    Upper(Box<Expr>),
    Lower(Box<Expr>),
    Trim(Box<Expr>),
    Length(Box<Expr>),
    Add(Box<Expr>, Box<Expr>),
    Sub(Box<Expr>, Box<Expr>),
    Mul(Box<Expr>, Box<Expr>),
    Div(Box<Expr>, Box<Expr>),
    Mod(Box<Expr>, Box<Expr>),
    Min(Box<Expr>, Box<Expr>),
    Max(Box<Expr>, Box<Expr>),
    Gt(Box<Expr>, Box<Expr>),
    Lt(Box<Expr>, Box<Expr>),
    Ge(Box<Expr>, Box<Expr>),
    Le(Box<Expr>, Box<Expr>),
    Eq(Box<Expr>, Box<Expr>),
    Ne(Box<Expr>, Box<Expr>),
    Amp(Box<Expr>, Box<Expr>),
    StartsWith(Box<Expr>, Box<Expr>),
    EndsWith(Box<Expr>, Box<Expr>),
    Contains(Box<Expr>, Box<Expr>),
    Left(Box<Expr>, Box<Expr>),
    Right(Box<Expr>, Box<Expr>),
    Substring(Box<Expr>, Box<Expr>, Option<Box<Expr>>),
}

struct EvalCtx<'a> {
    table: &'a Table,
    row: usize,
    remaining: i64,
    cancel: &'a CancelFlag,
    ops: usize,
}

impl<'a> EvalCtx<'a> {
    #[inline]
    fn charge(&mut self, amt: i64) -> FlowResult<()> {
        self.ops += 1;
        if (self.ops & 1023) == 0 {
            self.cancel.check()?;
        }
        self.remaining -= amt;
        if self.remaining < 0 {
            return Err(FlowError::invalid(
                "This mapping requires too much work. Simplify the formulas or reduce the input.",
            ));
        }
        Ok(())
    }

    fn eval(&mut self, expr: &Expr) -> FlowResult<Val<'a>> {
        let res = match expr {
            Expr::Column(c) => Val::Str(Cow::Borrowed(self.table.cell(self.row, *c))),
            Expr::LitStr(s) => Val::Str(Cow::Owned(s.clone())),
            Expr::LitNum(n) => Val::Num(*n),
            Expr::RowNum => Val::Num(Decimal::from((self.row + 1) as i64)),
            Expr::Concat(args) => {
                let mut out = String::new();
                for a in args {
                    let part = self.eval(a)?.as_text();
                    out.push_str(part.as_ref());
                    if out.len() > MAX_CELL && out.encode_utf16().count() > MAX_CELL {
                        return Err(FlowError::invalid("A field exceeds 262,144 characters."));
                    }
                }
                Val::Str(Cow::Owned(out))
            }
            Expr::Coalesce(args) => {
                let mut found = None;
                for a in args {
                    let v = self.eval(a)?;
                    if !v.as_text().trim().is_empty() {
                        found = Some(v);
                        break;
                    }
                }
                found.unwrap_or(Val::Str(Cow::Borrowed("")))
            }
            Expr::If(c, t, f) => {
                if self.eval(c)?.as_bool()? {
                    self.eval(t)?
                } else {
                    self.eval(f)?
                }
            }
            Expr::And(a, b) => Val::from_bool(self.eval(a)?.as_bool()? && self.eval(b)?.as_bool()?),
            Expr::Or(a, b) => Val::from_bool(self.eval(a)?.as_bool()? || self.eval(b)?.as_bool()?),
            Expr::Not(a) => Val::from_bool(!self.eval(a)?.as_bool()?),
            Expr::Negate(a) => Val::Num(-self.eval(a)?.as_decimal()?),
            Expr::ToNumber(a) => Val::Num(self.eval(a)?.as_decimal()?),
            Expr::Cast(a, ty) => {
                let v = self.eval(a)?;
                match ty {
                    CastType::Int => {
                        let t = v.as_text();
                        if t.trim().is_empty() {
                            Val::Str(Cow::Borrowed(""))
                        } else {
                            let d = v.as_decimal().map_err(|_| {
                                FlowError::invalid(format!("Cannot cast '{}' to integer.", t.trim()))
                            })?;
                            if d != d.trunc() {
                                return Err(FlowError::invalid(format!(
                                    "Cannot cast '{}' to integer (has decimal part).",
                                    t.trim()
                                )));
                            }
                            let n = d.to_i32().ok_or_else(|| {
                                FlowError::invalid(format!(
                                    "Cannot cast '{}' to integer (out of range).",
                                    t.trim()
                                ))
                            })?;
                            Val::Num(Decimal::from(n))
                        }
                    }
                    CastType::BigInt => {
                        let t = v.as_text();
                        if t.trim().is_empty() {
                            Val::Str(Cow::Borrowed(""))
                        } else {
                            let d = v.as_decimal().map_err(|_| {
                                FlowError::invalid(format!("Cannot cast '{}' to bigint.", t.trim()))
                            })?;
                            if d != d.trunc() {
                                return Err(FlowError::invalid(format!(
                                    "Cannot cast '{}' to bigint (has decimal part).",
                                    t.trim()
                                )));
                            }
                            let n = d.to_i64().ok_or_else(|| {
                                FlowError::invalid(format!(
                                    "Cannot cast '{}' to bigint (out of range).",
                                    t.trim()
                                ))
                            })?;
                            Val::Num(Decimal::from(n))
                        }
                    }
                    CastType::Decimal => {
                        let t = v.as_text();
                        if t.trim().is_empty() {
                            Val::Str(Cow::Borrowed(""))
                        } else {
                            Val::Num(v.as_decimal().map_err(|_| {
                                FlowError::invalid(format!("Cannot cast '{}' to decimal.", t.trim()))
                            })?)
                        }
                    }
                    CastType::Text => Val::Str(v.as_text()),
                    CastType::Date => {
                        let t = v.as_text();
                        match parse_date_parts(t.as_ref(), None)? {
                            None => Val::Str(Cow::Borrowed("")),
                            Some((y, m, d)) => {
                                Val::Str(Cow::Owned(format!("{:04}-{:02}-{:02}", y, m, d)))
                            }
                        }
                    }
                    CastType::Bool => {
                        let t = v.as_text();
                        match parse_bool_cast(t.as_ref())? {
                            None => Val::Str(Cow::Borrowed("")),
                            Some(b) => Val::from_bool(b),
                        }
                    }
                }
            }
            Expr::CastDecimal(a, scale) => {
                let v = self.eval(a)?;
                let t = v.as_text();
                if t.trim().is_empty() {
                    Val::Str(Cow::Borrowed(""))
                } else {
                    let mut d = v.as_decimal().map_err(|_| {
                        FlowError::invalid(format!("Cannot cast '{}' to decimal.", t.trim()))
                    })?;
                    if let Some(se) = scale {
                        let digits = self.eval(se)?.as_int(0, 28)? as u32;
                        d = d.round_dp_with_strategy(digits, RoundingStrategy::MidpointAwayFromZero);
                    }
                    Val::Num(d)
                }
            }
            Expr::CastDate(a, fmt_expr) => {
                let v = self.eval(a)?;
                let t = v.as_text();
                let fmt_val = match fmt_expr {
                    Some(fe) => Some(self.eval(fe)?.as_text().into_owned()),
                    None => None,
                };
                match parse_date_parts(t.as_ref(), fmt_val.as_deref())? {
                    None => Val::Str(Cow::Borrowed("")),
                    Some((y, m, d)) => {
                        Val::Str(Cow::Owned(format!("{:04}-{:02}-{:02}", y, m, d)))
                    }
                }
            }
            Expr::FormatDate(a, fmt_expr) => {
                let v = self.eval(a)?;
                let t = v.as_text();
                let fmt = self.eval(fmt_expr)?.as_text();
                match parse_date_parts(t.as_ref(), None)? {
                    None => Val::Str(Cow::Borrowed("")),
                    Some(parts) => Val::Str(Cow::Owned(format_date_parts(parts, fmt.as_ref())?)),
                }
            }
            Expr::Abs(a) => Val::Num(self.eval(a)?.as_decimal()?.abs()),
            Expr::Round(a, d) => {
                let n = self.eval(a)?.as_decimal()?;
                let digits = match d {
                    Some(de) => self.eval(de)?.as_int(0, 28)? as u32,
                    None => 0,
                };
                Val::Num(n.round_dp_with_strategy(digits, RoundingStrategy::MidpointAwayFromZero))
            }
            Expr::IsBlank(a) => Val::from_bool(self.eval(a)?.as_text().trim().is_empty()),
            Expr::IsNumber(a) => {
                let v = self.eval(a)?;
                let ok = match v {
                    Val::Num(_) => true,
                    Val::Str(ref s) => parse_strict_decimal(s).is_some(),
                };
                Val::from_bool(ok)
            }
            Expr::Upper(a) => {
                let t = self.eval(a)?.as_text();
                Val::Str(Cow::Owned(t.to_uppercase()))
            }
            Expr::Lower(a) => {
                let t = self.eval(a)?.as_text();
                Val::Str(Cow::Owned(t.to_lowercase()))
            }
            Expr::Trim(a) => {
                let t = self.eval(a)?.as_text();
                match t {
                    Cow::Borrowed(s) => Val::Str(Cow::Borrowed(s.trim())),
                    Cow::Owned(s) => Val::Str(Cow::Owned(s.trim().to_string())),
                }
            }
            Expr::Length(a) => {
                let t = self.eval(a)?.as_text();
                let len = if t.is_ascii() && !t.as_bytes().contains(&b'\r') {
                    t.len()
                } else {
                    t.graphemes(true).count()
                };
                Val::Num(Decimal::from(len as i64))
            }
            Expr::Add(a, b) => {
                let l = self.eval(a)?.as_decimal()?;
                let r = self.eval(b)?.as_decimal()?;
                Val::Num(l.checked_add(r).ok_or(FlowError::Overflow)?)
            }
            Expr::Sub(a, b) => {
                let l = self.eval(a)?.as_decimal()?;
                let r = self.eval(b)?.as_decimal()?;
                Val::Num(l.checked_sub(r).ok_or(FlowError::Overflow)?)
            }
            Expr::Mul(a, b) => {
                let l = self.eval(a)?.as_decimal()?;
                let r = self.eval(b)?.as_decimal()?;
                Val::Num(l.checked_mul(r).ok_or(FlowError::Overflow)?)
            }
            Expr::Div(a, b) => {
                let l = self.eval(a)?.as_decimal()?;
                let r = self.eval(b)?.as_decimal()?;
                if r.is_zero() {
                    return Err(FlowError::invalid("Cannot divide by zero."));
                }
                Val::Num(l.checked_div(r).ok_or(FlowError::Overflow)?)
            }
            Expr::Mod(a, b) => {
                let l = self.eval(a)?.as_decimal()?;
                let r = self.eval(b)?.as_decimal()?;
                if r.is_zero() {
                    return Err(FlowError::invalid("Cannot divide by zero."));
                }
                Val::Num(l.checked_rem(r).ok_or(FlowError::Overflow)?)
            }
            Expr::Min(a, b) => {
                let l = self.eval(a)?.as_decimal()?;
                let r = self.eval(b)?.as_decimal()?;
                Val::Num(l.min(r))
            }
            Expr::Max(a, b) => {
                let l = self.eval(a)?.as_decimal()?;
                let r = self.eval(b)?.as_decimal()?;
                Val::Num(l.max(r))
            }
            Expr::Gt(a, b) => Val::from_bool(self.eval(a)?.as_decimal()? > self.eval(b)?.as_decimal()?),
            Expr::Lt(a, b) => Val::from_bool(self.eval(a)?.as_decimal()? < self.eval(b)?.as_decimal()?),
            Expr::Ge(a, b) => Val::from_bool(self.eval(a)?.as_decimal()? >= self.eval(b)?.as_decimal()?),
            Expr::Le(a, b) => Val::from_bool(self.eval(a)?.as_decimal()? <= self.eval(b)?.as_decimal()?),
            Expr::Eq(a, b) | Expr::Ne(a, b) => {
                let va = self.eval(a)?;
                let vb = self.eval(b)?;
                let same = if matches!(va, Val::Num(_)) || matches!(vb, Val::Num(_)) {
                    va.as_decimal()? == vb.as_decimal()?
                } else {
                    let sa = va.as_text();
                    let sb = vb.as_text();
                    if sa.is_ascii() && sb.is_ascii() {
                        sa.eq_ignore_ascii_case(&sb)
                    } else {
                        sa.to_lowercase() == sb.to_lowercase()
                    }
                };
                Val::from_bool(if matches!(expr, Expr::Eq(_, _)) { same } else { !same })
            }
            Expr::Amp(a, b) => {
                let sa = self.eval(a)?.as_text();
                let sb = self.eval(b)?.as_text();
                let mut out = String::with_capacity(sa.len() + sb.len());
                out.push_str(&sa);
                out.push_str(&sb);
                if out.len() > MAX_CELL && out.encode_utf16().count() > MAX_CELL {
                    return Err(FlowError::invalid("A field exceeds 262,144 characters."));
                }
                Val::Str(Cow::Owned(out))
            }
            Expr::StartsWith(a, b) => {
                let sa = self.eval(a)?.as_text();
                let sb = self.eval(b)?.as_text();
                let ok = if sa.is_ascii() && sb.is_ascii() {
                    sa.len() >= sb.len() && sa[..sb.len()].eq_ignore_ascii_case(&sb)
                } else {
                    sa.to_lowercase().starts_with(&sb.to_lowercase())
                };
                Val::from_bool(ok)
            }
            Expr::EndsWith(a, b) => {
                let sa = self.eval(a)?.as_text();
                let sb = self.eval(b)?.as_text();
                let ok = if sa.is_ascii() && sb.is_ascii() {
                    sa.len() >= sb.len() && sa[sa.len() - sb.len()..].eq_ignore_ascii_case(&sb)
                } else {
                    sa.to_lowercase().ends_with(&sb.to_lowercase())
                };
                Val::from_bool(ok)
            }
            Expr::Contains(a, b) => {
                let sa = self.eval(a)?.as_text();
                let sb = self.eval(b)?.as_text();
                if sa.is_ascii() && sb.is_ascii() {
                    if sb.len() > sa.len() {
                        Val::from_bool(false)
                    } else {
                        let work = (sa.len().saturating_sub(sb.len()) + 1) as i64 * sb.len() as i64;
                        self.charge(work)?;
                        Val::from_bool(sa.to_ascii_lowercase().contains(&sb.to_ascii_lowercase()))
                    }
                } else {
                    let la = sa.to_lowercase();
                    let lb = sb.to_lowercase();
                    if lb.len() > la.len() {
                        Val::from_bool(false)
                    } else {
                        let work = ((la.len().saturating_sub(lb.len()) + 1) as i64)
                            .saturating_mul(lb.len() as i64);
                        self.charge(work)?;
                        Val::from_bool(la.contains(&lb))
                    }
                }
            }
            Expr::Left(a, b) => {
                let s = self.eval(a)?.as_text();
                let n = self.eval(b)?.as_int(0, i32::MAX)? as usize;
                slice_graphemes(s, 0, n)
            }
            Expr::Right(a, b) => {
                let s = self.eval(a)?.as_text();
                let n = self.eval(b)?.as_int(0, i32::MAX)? as usize;
                let total = if s.is_ascii() && !s.as_bytes().contains(&b'\r') {
                    s.len()
                } else {
                    s.graphemes(true).count()
                };
                let start = total.saturating_sub(n);
                slice_graphemes(s, start, n)
            }
            Expr::Substring(a, b, c) => {
                let s = self.eval(a)?.as_text();
                let start1 = self.eval(b)?.as_int(1, i32::MAX)? as usize;
                let count = match c {
                    Some(ce) => self.eval(ce)?.as_int(0, i32::MAX)? as usize,
                    None => usize::MAX,
                };
                slice_graphemes(s, start1 - 1, count)
            }
        };
        let cost = match &res {
            Val::Num(_) => 8,
            Val::Str(s) => 8 + s.len() as i64,
        };
        self.charge(cost)?;
        Ok(res)
    }
}

fn slice_graphemes<'a>(s: Cow<'a, str>, start: usize, count: usize) -> Val<'a> {
    if count == 0 {
        return Val::Str(Cow::Borrowed(""));
    }
    if s.is_ascii() && !s.as_bytes().contains(&b'\r') {
        let len = s.len();
        if start >= len {
            return Val::Str(Cow::Borrowed(""));
        }
        let end = start.saturating_add(count).min(len);
        return match s {
            Cow::Borrowed(b) => Val::Str(Cow::Borrowed(&b[start..end])),
            Cow::Owned(o) => Val::Str(Cow::Owned(o[start..end].to_string())),
        };
    }
    let out: String = s.graphemes(true).skip(start).take(count).collect();
    Val::Str(Cow::Owned(out))
}

struct Parser<'a> {
    input: &'a Table,
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a Table, src: &'a str) -> FlowResult<Self> {
        if src.contains('\0') {
            return Err(FlowError::invalid("Remove the null character."));
        }
        Ok(Self {
            input,
            src,
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
            nodes: 0,
        })
    }

    fn err(&self, msg: &str) -> FlowError {
        let mut pos = self.pos.min(self.src.len());
        while pos > 0 && !self.src.is_char_boundary(pos) {
            pos -= 1;
        }
        FlowError::invalid(format!(
            "Character {} · {}",
            self.src[..pos].chars().count() + 1,
            msg
        ))
    }

    fn cur(&self) -> u8 {
        if self.pos < self.bytes.len() {
            self.bytes[self.pos]
        } else {
            0
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            let ch = self.src[self.pos..].chars().next().unwrap();
            if ch.is_whitespace() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn take(&mut self, ch: u8) -> bool {
        if self.cur() == ch {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn quoted(&mut self, close: u8) -> FlowResult<String> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            if !self.take(close) {
                let c = self.src[self.pos..].chars().next().unwrap();
                out.push(c);
                self.pos += c.len_utf8();
            } else if self.take(close) {
                out.push(close as char);
            } else {
                return Ok(out);
            }
        }
        Err(self.err(&format!("Missing closing {}.", close as char)))
    }

    fn output_name(&mut self) -> FlowResult<String> {
        self.skip_ws();
        let name = if self.cur() == b'[' {
            self.quoted(b']')?.trim().to_string()
        } else {
            let start = self.pos;
            while self.cur() != b'=' && self.cur() != 0 {
                self.pos += 1;
            }
            self.src[start..self.pos].trim().to_string()
        };
        self.skip_ws();
        if !self.take(b'=')
            || name.is_empty()
            || name.chars().count() > 128
            || name.chars().any(|c| c.is_control())
        {
            return Err(self.err(
                "Enter a name of 1–128 characters followed by = and an expression.",
            ));
        }
        Ok(name)
    }

    fn formula(&mut self) -> FlowResult<Expr> {
        let e = self.parse_expr(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("Unexpected text after the expression."));
        }
        Ok(e)
    }

    fn peek_op(&self) -> (&'static str, u8) {
        let rem = &self.bytes[self.pos..];
        if rem.len() >= 2 {
            match (rem[0], rem[1]) {
                (b'|', b'|') => return ("||", 1),
                (b'&', b'&') => return ("&&", 2),
                (b'=', b'=') => return ("==", 3),
                (b'!', b'=') => return ("!=", 3),
                (b'<', b'>') => return ("<>", 3),
                (b'<', b'=') => return ("<=", 3),
                (b'>', b'=') => return (">=", 3),
                _ => {}
            }
        }
        if !rem.is_empty() {
            match rem[0] {
                b'=' => return ("=", 3),
                b'<' => return ("<", 3),
                b'>' => return (">", 3),
                b'&' => return ("&", 4),
                b'+' => return ("+", 5),
                b'-' => return ("-", 5),
                b'*' => return ("*", 6),
                b'/' => return ("/", 6),
                b'%' => return ("%", 6),
                _ => {}
            }
        }
        ("", 0)
    }

    fn parse_expr(&mut self, priority: u8) -> FlowResult<Expr> {
        self.depth += 1;
        self.nodes += 1;
        if self.depth > 32 || self.nodes > 128 {
            return Err(self.err(
                "Simplify the expression. Allow up to 32 levels and 128 terms.",
            ));
        }
        self.skip_ws();
        let mut left = if self.take(b'-') {
            Expr::Negate(Box::new(self.parse_expr(6)?))
        } else if self.take(b'+') {
            Expr::ToNumber(Box::new(self.parse_expr(6)?))
        } else if self.take(b'!') {
            Expr::Not(Box::new(self.parse_expr(6)?))
        } else if self.take(b'(') {
            let inner = self.parse_expr(0)?;
            if !self.take(b')') {
                return Err(self.err("Expected a closing parenthesis."));
            }
            inner
        } else if self.cur() == b'[' {
            let col = self.quoted(b']')?;
            if col.chars().count() > 128 {
                return Err(self.err("Use a column name of up to 128 characters."));
            }
            Expr::Column(self.input.index_of(&col)?)
        } else if self.cur() == b'\'' || self.cur() == b'"' {
            let q = self.cur();
            Expr::LitStr(self.quoted(q)?)
        } else if self.cur().is_ascii_digit() || self.cur() == b'.' {
            let start = self.pos;
            while self.cur().is_ascii_digit() || self.cur() == b'.' {
                self.pos += 1;
            }
            Expr::LitNum(number(&self.src[start..self.pos])?)
        } else if self.cur().is_ascii_alphabetic() {
            self.parse_fn()?
        } else {
            return Err(self.err(
                "Expected [column], a literal, a function or parentheses.",
            ));
        };

        loop {
            self.skip_ws();
            let (op, lvl) = self.peek_op();
            if lvl <= priority {
                break;
            }
            self.pos += op.len();
            let right = self.parse_expr(lvl)?;
            left = match op {
                "||" => Expr::Or(Box::new(left), Box::new(right)),
                "&&" => Expr::And(Box::new(left), Box::new(right)),
                "=" | "==" => Expr::Eq(Box::new(left), Box::new(right)),
                "!=" | "<>" => Expr::Ne(Box::new(left), Box::new(right)),
                "<" => Expr::Lt(Box::new(left), Box::new(right)),
                ">" => Expr::Gt(Box::new(left), Box::new(right)),
                "<=" => Expr::Le(Box::new(left), Box::new(right)),
                ">=" => Expr::Ge(Box::new(left), Box::new(right)),
                "&" => Expr::Amp(Box::new(left), Box::new(right)),
                "+" => Expr::Add(Box::new(left), Box::new(right)),
                "-" => Expr::Sub(Box::new(left), Box::new(right)),
                "*" => Expr::Mul(Box::new(left), Box::new(right)),
                "/" => Expr::Div(Box::new(left), Box::new(right)),
                "%" => Expr::Mod(Box::new(left), Box::new(right)),
                _ => return Err(self.err("Unknown operation.")),
            };
        }
        self.depth -= 1;
        Ok(left)
    }

    fn parse_fn(&mut self) -> FlowResult<Expr> {
        let start = self.pos;
        while self.cur().is_ascii_alphanumeric() || self.cur() == b'_' {
            self.pos += 1;
        }
        if self.pos - start > 32 {
            return Err(self.err("Unknown function."));
        }
        let name = self.src[start..self.pos].to_ascii_lowercase();
        if name == "true" || name == "false" {
            return Ok(Expr::LitStr(name));
        }
        self.skip_ws();
        if !self.take(b'(') {
            return Err(self.err("Use [brackets] for columns or quotes for text."));
        }
        let (min, max) = match name.as_str() {
            "row" => (0, 0),
            "trim" | "upper" | "lower" | "length" | "abs" | "number" | "not" | "isblank"
            | "isnumber" | "int" | "integer" | "toint" | "bigint" | "text" | "string" | "str"
            | "bool" | "boolean" => (1, 1),
            "round" | "decimal" | "numeric" | "date" => (1, 2),
            "min" | "max" | "and" | "or" | "contains" | "startswith" | "endswith" | "left"
            | "right" | "formatdate" | "cast" => (2, 2),
            "substring" => (2, 3),
            "if" => (3, 3),
            "concat" | "coalesce" => (1, 32),
            _ => return Err(self.err(&format!("Unknown function {}.", name))),
        };
        let mut args = Vec::new();
        self.skip_ws();
        if !self.take(b')') {
            loop {
                args.push(self.parse_expr(0)?);
                self.skip_ws();
                if !self.take(b',') {
                    break;
                }
            }
            if !self.take(b')') {
                return Err(self.err("Expected a comma or closing parenthesis."));
            }
        }
        if args.len() < min || args.len() > max {
            let msg = if min == max {
                format!("{} requires {} argument(s).", name, min)
            } else {
                format!("{} requires {} to {} argument(s).", name, min, max)
            };
            return Err(self.err(&msg));
        }
        let mut it = args.into_iter();
        Ok(match name.as_str() {
            "row" => Expr::RowNum,
            "trim" => Expr::Trim(Box::new(it.next().unwrap())),
            "upper" => Expr::Upper(Box::new(it.next().unwrap())),
            "lower" => Expr::Lower(Box::new(it.next().unwrap())),
            "length" => Expr::Length(Box::new(it.next().unwrap())),
            "abs" => Expr::Abs(Box::new(it.next().unwrap())),
            "number" => Expr::ToNumber(Box::new(it.next().unwrap())),
            "int" | "integer" | "toint" => Expr::Cast(Box::new(it.next().unwrap()), CastType::Int),
            "bigint" => Expr::Cast(Box::new(it.next().unwrap()), CastType::BigInt),
            "decimal" | "numeric" => {
                Expr::CastDecimal(Box::new(it.next().unwrap()), it.next().map(Box::new))
            }
            "text" | "string" | "str" => Expr::Cast(Box::new(it.next().unwrap()), CastType::Text),
            "date" => Expr::CastDate(Box::new(it.next().unwrap()), it.next().map(Box::new)),
            "formatdate" => Expr::FormatDate(
                Box::new(it.next().unwrap()),
                Box::new(it.next().unwrap()),
            ),
            "bool" | "boolean" => Expr::Cast(Box::new(it.next().unwrap()), CastType::Bool),
            "cast" => {
                let target_expr = it.next().unwrap();
                let type_expr = it.next().unwrap();
                let Expr::LitStr(type_name) = type_expr else {
                    return Err(self.err(
                        "cast() expects a quoted type name: 'int', 'bigint', 'decimal', 'text', 'date', or 'bool'.",
                    ));
                };
                let Some(ty) = CastType::parse(&type_name) else {
                    return Err(self.err(&format!(
                        "Unknown cast type '{}'. Use 'int', 'bigint', 'decimal', 'text', 'date', or 'bool'.",
                        type_name
                    )));
                };
                Expr::Cast(Box::new(target_expr), ty)
            }
            "not" => Expr::Not(Box::new(it.next().unwrap())),
            "isblank" => Expr::IsBlank(Box::new(it.next().unwrap())),
            "isnumber" => Expr::IsNumber(Box::new(it.next().unwrap())),
            "round" => Expr::Round(Box::new(it.next().unwrap()), it.next().map(Box::new)),
            "min" => Expr::Min(Box::new(it.next().unwrap()), Box::new(it.next().unwrap())),
            "max" => Expr::Max(Box::new(it.next().unwrap()), Box::new(it.next().unwrap())),
            "and" => Expr::And(Box::new(it.next().unwrap()), Box::new(it.next().unwrap())),
            "or" => Expr::Or(Box::new(it.next().unwrap()), Box::new(it.next().unwrap())),
            "contains" => Expr::Contains(Box::new(it.next().unwrap()), Box::new(it.next().unwrap())),
            "startswith" => Expr::StartsWith(Box::new(it.next().unwrap()), Box::new(it.next().unwrap())),
            "endswith" => Expr::EndsWith(Box::new(it.next().unwrap()), Box::new(it.next().unwrap())),
            "left" => Expr::Left(Box::new(it.next().unwrap()), Box::new(it.next().unwrap())),
            "right" => Expr::Right(Box::new(it.next().unwrap()), Box::new(it.next().unwrap())),
            "substring" => Expr::Substring(
                Box::new(it.next().unwrap()),
                Box::new(it.next().unwrap()),
                it.next().map(Box::new),
            ),
            "if" => Expr::If(
                Box::new(it.next().unwrap()),
                Box::new(it.next().unwrap()),
                Box::new(it.next().unwrap()),
            ),
            "concat" => Expr::Concat(it.collect()),
            "coalesce" => Expr::Coalesce(it.collect()),
            _ => unreachable!(),
        })
    }
}

fn eq_ignore_unicode_case(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
        || (!(a.is_ascii() && b.is_ascii()) && a.to_lowercase() == b.to_lowercase())
}

pub fn exec_map(data: &Table, text: &str, cancel: &CancelFlag) -> FlowResult<Table> {
    if text.len() > 65536 && text.chars().count() > 65536 {
        return Err(FlowError::invalid(
            "Keep the mapping within 65,536 characters.",
        ));
    }
    let mut keep = false;
    let mut names: Vec<String> = Vec::new();
    let mut formulas: Vec<Expr> = Vec::new();

    for (idx, line) in text.lines().enumerate() {
        cancel.check()?;
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "*" {
            if keep {
                return Err(FlowError::invalid(format!(
                    "Mapping line {} · Use * just once.",
                    line_no
                )));
            }
            keep = true;
            continue;
        }
        if names.len() == MAX_COLUMNS {
            return Err(FlowError::invalid(format!(
                "Mapping line {} · Use at most 128 output columns.",
                line_no
            )));
        }
        let res = (|| -> FlowResult<(String, Expr)> {
            let mut p = Parser::new(data, line)?;
            let name = p.output_name()?;
            if names.iter().any(|n| eq_ignore_unicode_case(n, &name)) {
                return Err(FlowError::invalid(
                    "Duplicate output name. Assign a column only once.",
                ));
            }
            let expr = p.formula()?;
            Ok((name, expr))
        })();
        match res {
            Ok((n, e)) => {
                names.push(n);
                formulas.push(e);
            }
            Err(e) => {
                return Err(FlowError::invalid(format!(
                    "Mapping line {} · {}",
                    line_no, e
                )));
            }
        }
    }

    if !keep && names.is_empty() {
        return Err(FlowError::invalid(
            "Enter an output name = expression, or * for all inputs.",
        ));
    }

    let mut headers: Vec<String> = if keep {
        data.headers().to_vec()
    } else {
        Vec::new()
    };
    let mut targets = Vec::with_capacity(names.len());
    for name in &names {
        if let Some(pos) = headers.iter().position(|h| eq_ignore_unicode_case(h, name)) {
            headers[pos] = name.clone();
            targets.push(pos);
        } else {
            targets.push(headers.len());
            headers.push(name.clone());
        }
    }

    let out_cols = headers.len();
    let in_cols = data.col_count();
    let rows = data.row_count();
    let mut out = Table::with_capacity(&headers, rows, data.arena_bytes() + rows * formulas.len() * 12)?;
    if keep {
        out.inherit_columns(data);
    }
    for (j, f) in formulas.iter().enumerate() {
        let spec = match f {
            Expr::Column(c) => data.column_spec(*c).cloned(),
            Expr::Cast(_, ty) => ty.schema_spec(),
            Expr::CastDecimal(_, _) => CastType::Decimal.schema_spec(),
            Expr::CastDate(_, _) => CastType::Date.schema_spec(),
            Expr::FormatDate(_, _) => CastType::Text.schema_spec(),
            _ => None,
        };
        out.set_column_spec(targets[j], spec);
    }

    if rows == 0 {
        return Ok(out);
    }

    // Parallel chunked evaluation with rayon for large tables (>= 4096 rows)!
    if rows >= 4096 && !formulas.is_empty() {
        let chunk_size = (rows / rayon::current_num_threads().max(1)).clamp(1024, 16384);
        let chunks: Vec<Result<Vec<String>, FlowError>> = (0..rows)
            .step_by(chunk_size)
            .collect::<Vec<_>>()
            .into_par_iter()
            .map(|start| {
                let end = (start + chunk_size).min(rows);
                let mut results = Vec::with_capacity((end - start) * formulas.len());
                let mut ctx = EvalCtx {
                    table: data,
                    row: 0,
                    remaining: 256 * 1024 * 1024,
                    cancel,
                    ops: 0,
                };
                for r in start..end {
                    ctx.row = r;
                    for (j, f) in formulas.iter().enumerate() {
                        match ctx.eval(f) {
                            Ok(v) => results.push(v.as_text().into_owned()),
                            Err(FlowError::Canceled) => return Err(FlowError::Canceled),
                            Err(FlowError::Overflow) => return Err(row_err(r, FlowError::Overflow)),
                            Err(e) => {
                                return Err(row_err(
                                    r,
                                    FlowError::invalid(format!("{} · {}", names[j], e)),
                                ));
                            }
                        }
                    }
                }
                Ok(results)
            })
            .collect();

        // Map formula index per output column
        let mut col_formula: Vec<Option<usize>> = vec![None; out_cols];
        for (fi, &t) in targets.iter().enumerate() {
            col_formula[t] = Some(fi);
        }

        let f_count = formulas.len();
        let mut r = 0usize;
        for chunk in chunks {
            let vals = chunk?;
            let chunk_rows = vals.len() / f_count;
            for cr in 0..chunk_rows {
                if (r & 255) == 0 {
                    cancel.check()?;
                }
                let base = cr * f_count;
                let mut g = out.start_row()?;
                for c in 0..out_cols {
                    if let Some(fi) = col_formula[c] {
                        out.push_stream_cell(&mut g, &vals[base + fi])?;
                    } else if keep && c < in_cols {
                        out.push_stream_cell(&mut g, data.cell(r, c))?;
                    } else {
                        out.push_stream_cell(&mut g, "")?;
                    }
                }
                out.finish_row(g)?;
                r += 1;
            }
        }
        return Ok(out);
    }

    // Sequential path for small tables (zero thread-sync overhead)
    let mut col_formula: Vec<Option<usize>> = vec![None; out_cols];
    for (fi, &t) in targets.iter().enumerate() {
        col_formula[t] = Some(fi);
    }
    let mut ctx = EvalCtx {
        table: data,
        row: 0,
        remaining: 256 * 1024 * 1024,
        cancel,
        ops: 0,
    };
    let mut eval_buf: Vec<String> = vec![String::new(); formulas.len()];
    for r in 0..rows {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        ctx.row = r;
        for (j, f) in formulas.iter().enumerate() {
            match ctx.eval(f) {
                Ok(v) => {
                    eval_buf[j].clear();
                    eval_buf[j].push_str(v.as_text().as_ref());
                }
                Err(FlowError::Canceled) => return Err(FlowError::Canceled),
                Err(FlowError::Overflow) => return Err(row_err(r, FlowError::Overflow)),
                Err(e) => {
                    return Err(row_err(
                        r,
                        FlowError::invalid(format!("{} · {}", names[j], e)),
                    ));
                }
            }
        }
        let mut g = out.start_row()?;
        for c in 0..out_cols {
            if let Some(fi) = col_formula[c] {
                out.push_stream_cell(&mut g, &eval_buf[fi])?;
            } else if keep && c < in_cols {
                out.push_stream_cell(&mut g, data.cell(r, c))?;
            } else {
                out.push_stream_cell(&mut g, "")?;
            }
        }
        out.finish_row(g)?;
    }
    Ok(out)
}
