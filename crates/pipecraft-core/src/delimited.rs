use crate::error::{CancelFlag, FlowError, FlowResult};
use crate::table::{Table, MAX_CELL, MAX_COLUMNS};
use std::io::Write;

/// Fast, zero-per-cell-allocation UTF-8 CSV/TSV parser streaming directly into a `Table` arena.
pub fn parse(input: &str, sep: u8, cancel: &CancelFlag) -> FlowResult<Table> {
    let input = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    if input.trim().is_empty() {
        return Err(FlowError::invalid("Provide a table with a header row."));
    }
    if input.as_bytes().contains(&0) {
        return Err(FlowError::invalid(
            "Use plain UTF-8 text without null characters.",
        ));
    }

    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut table: Option<Table> = None;
    let mut headers: Vec<String> = Vec::with_capacity(16);
    let mut row_guard = None;
    let mut scratch = String::new();
    let mut use_scratch = false;
    let mut slice_start = 0usize;
    let mut slice_len = 0usize;
    let mut quoted = false;
    let mut closed = false;
    let mut record_start = 0usize;
    let mut col = 0usize;

    let mut i = 0usize;
    while i <= len {
        if (i & 8191) == 0 {
            cancel.check()?;
        }
        let ch = if i == len { b'\n' } else { bytes[i] };

        if quoted {
            if ch != b'"' {
                if use_scratch {
                    // Advance one full UTF-8 character or byte safely
                    let next = if i < len {
                        let c = input[i..].chars().next().unwrap();
                        scratch.push(c);
                        i + c.len_utf8()
                    } else {
                        scratch.push('\n');
                        i + 1
                    };
                    if scratch.len() > MAX_CELL * 4 {
                        return Err(FlowError::invalid("One field exceeds 262,144 characters."));
                    }
                    i = next;
                    continue;
                } else {
                    slice_len += 1;
                    i += 1;
                    continue;
                }
            } else if i + 1 < len && bytes[i + 1] == b'"' {
                if !use_scratch {
                    scratch.clear();
                    scratch.push_str(&input[slice_start..slice_start + slice_len]);
                    use_scratch = true;
                }
                scratch.push('"');
                i += 2;
                continue;
            } else {
                quoted = false;
                closed = true;
                i += 1;
                continue;
            }
        }

        if ch == sep || ch == b'\r' || ch == b'\n' {
            let field: &str = if use_scratch {
                scratch.as_str()
            } else {
                &input[slice_start..slice_start + slice_len]
            };
            let field_chars = if field.is_ascii() {
                field.len()
            } else {
                field.encode_utf16().count()
            };
            if field_chars > MAX_CELL {
                return Err(FlowError::invalid("One field exceeds 262,144 characters."));
            }

            if let Some(ref mut t) = table {
                if col == MAX_COLUMNS {
                    return Err(FlowError::invalid("Use at most 128 columns."));
                }
                if i > record_start || ch == sep {
                    if row_guard.is_none() {
                        row_guard = Some(t.start_row()?);
                    }
                    if let Some(ref mut g) = row_guard {
                        t.push_stream_cell(g, field)?;
                    }
                }
                col += 1;
            } else {
                if headers.len() == MAX_COLUMNS {
                    return Err(FlowError::invalid("Use at most 128 columns."));
                }
                if i > record_start || ch == sep {
                    headers.push(field.to_string());
                }
            }

            use_scratch = false;
            slice_len = 0;
            closed = false;

            if ch == sep {
                i += 1;
                slice_start = i;
                continue;
            }

            if i > record_start {
                if table.is_none() {
                    let est_rows = (len / 48).clamp(64, 100_000);
                    let t = Table::with_capacity(&headers, est_rows, len)?;
                    headers.clear();
                    table = Some(t);
                } else if let (Some(ref mut t), Some(g)) = (&mut table, row_guard.take()) {
                    t.finish_row(g)?;
                }
            } else {
                headers.clear();
                if let (Some(ref mut t), Some(g)) = (&mut table, row_guard.take()) {
                    t.abort_row(&g);
                }
            }

            col = 0;
            if ch == b'\r' && i + 1 < len && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
            record_start = i;
            slice_start = i;
            continue;
        }

        if closed || (ch == b'"' && (if use_scratch { !scratch.is_empty() } else { slice_len > 0 })) {
            let rec_no = table.as_ref().map(|t| t.row_count() + 2).unwrap_or(1);
            return Err(FlowError::invalid(format!(
                "Unexpected text or quote in record {}. Check quotes and the separator.",
                rec_no
            )));
        }

        if ch == b'"' {
            quoted = true;
            use_scratch = false;
            slice_start = i + 1;
            slice_len = 0;
            i += 1;
            continue;
        }

        if slice_len == 0 {
            slice_start = i;
        }
        slice_len += 1;
        i += 1;
    }

    if quoted {
        return Err(FlowError::invalid("A quoted field has no closing quote."));
    }
    table.ok_or_else(|| FlowError::invalid("Provide a header row."))
}

/// Fast single-record parser for `Extra::parse_fields` (zero intermediate Table).
pub fn parse_single_record<'a>(
    input: &'a str,
    sep: u8,
    expected_cols: usize,
    out: &mut Vec<std::borrow::Cow<'a, str>>,
) -> FlowResult<()> {
    out.clear();
    if input.as_bytes().contains(&0) {
        return Err(FlowError::invalid(
            "Use plain UTF-8 text without null characters.",
        ));
    }
    if input.is_empty() {
        if expected_cols != 1 {
            return Err(FlowError::invalid(format!(
                "Record 2 has 1 fields. Expected {}.",
                expected_cols
            )));
        }
        out.push(std::borrow::Cow::Borrowed(""));
        return Ok(());
    }

    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut quoted = false;
    let mut closed = false;
    let mut use_scratch = false;
    let mut scratch = String::new();
    let mut slice_start = 0usize;
    let mut slice_len = 0usize;
    let mut record_start = 0usize;
    let mut col = 0usize;
    let mut records = 0usize;

    let mut i = 0usize;
    while i <= len {
        let ch = if i == len { b'\n' } else { bytes[i] };
        if quoted {
            if ch != b'"' {
                if use_scratch {
                    if i < len {
                        let c = input[i..].chars().next().unwrap();
                        scratch.push(c);
                        i += c.len_utf8();
                    } else {
                        scratch.push('\n');
                        i += 1;
                    }
                } else {
                    slice_len += 1;
                    i += 1;
                }
                continue;
            } else if i + 1 < len && bytes[i + 1] == b'"' {
                if !use_scratch {
                    scratch.clear();
                    scratch.push_str(&input[slice_start..slice_start + slice_len]);
                    use_scratch = true;
                }
                scratch.push('"');
                i += 2;
                continue;
            } else {
                quoted = false;
                closed = true;
                i += 1;
                continue;
            }
        }

        if ch == sep || ch == b'\r' || ch == b'\n' {
            if col == MAX_COLUMNS {
                return Err(FlowError::invalid("Use at most 128 columns."));
            }
            if records == 0 && (i > record_start || ch == sep) {
                let val = if use_scratch {
                    std::borrow::Cow::Owned(std::mem::take(&mut scratch))
                } else {
                    std::borrow::Cow::Borrowed(&input[slice_start..slice_start + slice_len])
                };
                if val.encode_utf16().count() > MAX_CELL {
                    return Err(FlowError::invalid("One field exceeds 262,144 characters."));
                }
                out.push(val);
            }
            col += 1;
            use_scratch = false;
            slice_len = 0;
            closed = false;

            if ch == sep {
                i += 1;
                slice_start = i;
                continue;
            }

            if i > record_start {
                if col != expected_cols {
                    return Err(FlowError::invalid(format!(
                        "Record {} has {} fields. Expected {}.",
                        records + 2,
                        col,
                        expected_cols
                    )));
                }
                records += 1;
                if records > 1 {
                    return Err(FlowError::invalid(
                        "Expected one delimited record in the cell.",
                    ));
                }
            }
            col = 0;
            if ch == b'\r' && i + 1 < len && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
            record_start = i;
            slice_start = i;
            continue;
        }

        if closed || (ch == b'"' && (if use_scratch { !scratch.is_empty() } else { slice_len > 0 })) {
            return Err(FlowError::invalid(format!(
                "Unexpected text or quote in record {}. Check quotes and the separator.",
                records + 2
            )));
        }

        if ch == b'"' {
            quoted = true;
            use_scratch = false;
            slice_start = i + 1;
            slice_len = 0;
            i += 1;
            continue;
        }

        if slice_len == 0 {
            slice_start = i;
        }
        slice_len += 1;
        i += 1;
    }

    if quoted {
        return Err(FlowError::invalid("A quoted field has no closing quote."));
    }
    if records != 1 {
        return Err(FlowError::invalid(
            "Expected one delimited record in the cell.",
        ));
    }
    Ok(())
}

#[inline]
fn write_cell<W: Write>(w: &mut W, s: &str, sep: u8, single_col: bool) -> std::io::Result<()> {
    let bytes = s.as_bytes();
    let mut quote = bytes.is_empty() && single_col;
    let mut has_quote = false;
    if !quote {
        for &b in bytes {
            if b == b'"' {
                quote = true;
                has_quote = true;
                break;
            }
            if b == sep || b == b'\r' || b == b'\n' {
                quote = true;
            }
        }
    }
    if !quote {
        w.write_all(bytes)
    } else if !has_quote {
        w.write_all(b"\"")?;
        w.write_all(bytes)?;
        w.write_all(b"\"")
    } else {
        w.write_all(b"\"")?;
        let mut start = 0usize;
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'"' {
                if i > start {
                    w.write_all(&bytes[start..i])?;
                }
                w.write_all(b"\"\"")?;
                start = i + 1;
            }
        }
        if start < bytes.len() {
            w.write_all(&bytes[start..])?;
        }
        w.write_all(b"\"")
    }
}

pub fn write<W: Write>(
    table: &Table,
    w: &mut W,
    sep: u8,
    cancel: &CancelFlag,
) -> FlowResult<()> {
    let cols = table.col_count();
    let single = cols == 1;
    let sep_buf = [sep];

    for (c, h) in table.headers().iter().enumerate() {
        if c > 0 {
            w.write_all(&sep_buf)?;
        }
        write_cell(w, h, sep, single)?;
    }
    w.write_all(b"\r\n")?;

    for r in 0..table.row_count() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        for c in 0..cols {
            if c > 0 {
                w.write_all(&sep_buf)?;
            }
            write_cell(w, table.cell(r, c), sep, single)?;
        }
        w.write_all(b"\r\n")?;
    }
    Ok(())
}
