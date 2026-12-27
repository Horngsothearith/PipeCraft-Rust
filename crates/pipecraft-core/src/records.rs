use crate::error::{CancelFlag, FlowError, FlowResult};
use crate::table::{Table, MAX_CELL, MAX_CELLS, MAX_COLUMNS, MAX_ROWS, MAX_TEXT};
use ahash::{AHashMap, AHashSet};
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use quick_xml::Reader as XmlReader;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::io::{BufWriter, Write};

const MAX_INPUT_CHARS: usize = 32 * 1024 * 1024;
const MAX_DEPTH: usize = 64;
const MAX_JSON_NODES: usize = 4_500_000;
const MAX_BFS_OBJECTS: usize = 4096;
const MAX_XML_PATHS: usize = 4096;

pub fn read(bytes: &[u8], format: &str, path: &str, cancel: &CancelFlag) -> FlowResult<Table> {
    cancel.check()?;
    let kind = normalize_format(format)?;
    let text = decode_utf8(bytes)?;
    match kind {
        "JSON" => read_json(text, path, cancel),
        "JSONL" => read_jsonl(text, path, cancel),
        "XML" => read_xml(text, path, cancel),
        _ => unreachable!(),
    }
}

pub fn write<W: Write>(
    stream: &mut W,
    data: &Table,
    format: &str,
    cancel: &CancelFlag,
) -> FlowResult<()> {
    cancel.check()?;
    let kind = normalize_format(format)?;
    match kind {
        "JSON" => write_json(stream, data, cancel),
        "JSONL" => write_jsonl(stream, data, cancel),
        "XML" => write_xml(stream, data, cancel),
        _ => unreachable!(),
    }
}

fn normalize_format(format: &str) -> FlowResult<&'static str> {
    let trimmed = format.trim();
    if trimmed.is_empty() {
        return Err(FlowError::invalid(
            "Choose a supported format: JSON, JSONL, or XML.",
        ));
    }
    match trimmed.to_ascii_uppercase().as_str() {
        "JSON" => Ok("JSON"),
        "JSONL" => Ok("JSONL"),
        "XML" => Ok("XML"),
        _ => Err(FlowError::invalid(format!(
            "Unsupported format \"{}\". Use JSON, JSONL, or XML.",
            format
        ))),
    }
}

fn decode_utf8(bytes: &[u8]) -> FlowResult<&str> {
    if bytes.is_empty() {
        return Err(FlowError::invalid("Provide non-empty UTF-8 data."));
    }
    if bytes.contains(&0) {
        return Err(FlowError::invalid(
            "Use plain UTF-8 text without null characters.",
        ));
    }
    let slice = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        &bytes[3..]
    } else {
        bytes
    };
    if slice.is_empty() {
        return Err(FlowError::invalid("Provide non-empty UTF-8 data."));
    }
    if slice.len() > MAX_INPUT_CHARS * 4 {
        return Err(FlowError::invalid(
            "Input exceeds the 32 million character limit.",
        ));
    }
    let text = std::str::from_utf8(slice).map_err(|_| FlowError::invalid("Use valid UTF-8 text."))?;
    if text.len() > MAX_INPUT_CHARS && text.chars().count() > MAX_INPUT_CHARS {
        return Err(FlowError::invalid(
            "Input exceeds the 32 million character limit.",
        ));
    }
    if text.trim().is_empty() {
        return Err(FlowError::invalid("Provide non-empty UTF-8 data."));
    }
    Ok(text)
}

fn parse_path<'a>(path: &'a str, sep_dot: bool) -> FlowResult<Option<Vec<&'a str>>> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let stripped = trimmed.strip_prefix('/').unwrap_or(trimmed);
    if stripped.is_empty() {
        return Err(FlowError::invalid(format!("Invalid path \"{}\".", path)));
    }
    let segments: Vec<&str> = if sep_dot {
        stripped.split(|c| c == '.' || c == '/').collect()
    } else {
        stripped.split('/').collect()
    };
    if segments.len() > MAX_DEPTH {
        return Err(FlowError::invalid(format!(
            "Path depth exceeds {}.",
            MAX_DEPTH
        )));
    }
    for s in &segments {
        if s.trim().is_empty() {
            return Err(FlowError::invalid(format!("Invalid path \"{}\".", path)));
        }
    }
    Ok(Some(segments))
}

// =========================================================================
// Strict zero-copy-borrowing RFC 8259 JSON / JSONL parser
// =========================================================================

enum JsonVal<'a> {
    Null,
    Bool(bool),
    Number(&'a str),
    Str(Cow<'a, str>),
    Array(Vec<JsonVal<'a>>),
    Object(Vec<(Cow<'a, str>, JsonVal<'a>)>),
}

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    start: usize,
    end: usize,
    pos: usize,
    depth: usize,
    nodes: usize,
    ops: usize,
    cancel: &'a CancelFlag,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str, start: usize, end: usize, cancel: &'a CancelFlag) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            start,
            end,
            pos: start,
            depth: 0,
            nodes: 0,
            ops: 0,
            cancel,
        }
    }

    #[inline]
    fn tick(&mut self) -> FlowResult<()> {
        self.ops += 1;
        if (self.ops & 4095) == 0 {
            self.cancel.check()?;
        }
        Ok(())
    }

    #[inline]
    fn skip_ws(&mut self) {
        while self.pos < self.end {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn char_pos(&self) -> usize {
        let mut p = self.pos.min(self.end);
        while p > self.start && !self.src.is_char_boundary(p) {
            p -= 1;
        }
        self.src[self.start..p].chars().count() + 1
    }

    fn peek_char_at(&self, pos: usize) -> char {
        self.src
            .get(pos..)
            .and_then(|s| s.chars().next())
            .unwrap_or('\u{FFFD}')
    }

    fn parse_root(&mut self) -> FlowResult<JsonVal<'a>> {
        self.skip_ws();
        if self.pos >= self.end {
            return Err(FlowError::invalid("Unexpected end of JSON input."));
        }
        let val = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.end {
            return Err(FlowError::invalid(format!(
                "Unexpected trailing characters in JSON at position {}.",
                self.char_pos()
            )));
        }
        Ok(val)
    }

    fn parse_value(&mut self) -> FlowResult<JsonVal<'a>> {
        self.tick()?;
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err(FlowError::invalid("JSON input contains too many values."));
        }
        self.skip_ws();
        if self.pos >= self.end {
            return Err(FlowError::invalid("Unexpected end of JSON input."));
        }
        match self.bytes[self.pos] {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => Ok(JsonVal::Str(self.parse_string()?)),
            b't' => self.parse_lit(b"true", JsonVal::Bool(true)),
            b'f' => self.parse_lit(b"false", JsonVal::Bool(false)),
            b'n' => self.parse_lit(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => Ok(JsonVal::Number(self.parse_number()?)),
            _ => Err(FlowError::invalid(format!(
                "Unexpected character '{}' in JSON at position {}.",
                self.peek_char_at(self.pos),
                self.char_pos()
            ))),
        }
    }

    fn parse_lit(&mut self, lit: &[u8], out: JsonVal<'a>) -> FlowResult<JsonVal<'a>> {
        if self.pos + lit.len() > self.end || &self.bytes[self.pos..self.pos + lit.len()] != lit {
            return Err(FlowError::invalid(format!(
                "Invalid JSON token at position {}.",
                self.char_pos()
            )));
        }
        self.pos += lit.len();
        Ok(out)
    }

    fn parse_object(&mut self) -> FlowResult<JsonVal<'a>> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(FlowError::invalid(format!(
                "JSON nesting depth exceeds {}.",
                MAX_DEPTH
            )));
        }
        self.pos += 1; // '{'
        let mut fields: Vec<(Cow<'a, str>, JsonVal<'a>)> = Vec::new();
        let mut seen: Option<AHashSet<Cow<'a, str>>> = None;
        self.skip_ws();
        if self.pos < self.end && self.bytes[self.pos] == b'}' {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Object(fields));
        }
        loop {
            self.skip_ws();
            if self.pos >= self.end || self.bytes[self.pos] != b'"' {
                return Err(FlowError::invalid(format!(
                    "Expected JSON property name at position {}.",
                    self.char_pos()
                )));
            }
            let key = self.parse_string()?;
            if let Some(ref mut set) = seen {
                if !set.insert(key.clone()) {
                    return Err(FlowError::invalid(format!(
                        "Duplicate JSON property \"{}\".",
                        key
                    )));
                }
            } else if fields.len() < 16 {
                for (existing, _) in &fields {
                    if existing.as_ref() == key.as_ref() {
                        return Err(FlowError::invalid(format!(
                            "Duplicate JSON property \"{}\".",
                            key
                        )));
                    }
                }
            } else {
                let mut set = AHashSet::with_capacity(fields.len() + 8);
                for (existing, _) in &fields {
                    set.insert(existing.clone());
                }
                if !set.insert(key.clone()) {
                    return Err(FlowError::invalid(format!(
                        "Duplicate JSON property \"{}\".",
                        key
                    )));
                }
                seen = Some(set);
            }
            self.skip_ws();
            if self.pos >= self.end || self.bytes[self.pos] != b':' {
                return Err(FlowError::invalid(format!(
                    "Expected ':' after JSON property name at position {}.",
                    self.char_pos()
                )));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            fields.push((key, val));
            self.skip_ws();
            if self.pos >= self.end {
                return Err(FlowError::invalid("Unterminated JSON object."));
            }
            match self.bytes[self.pos] {
                b'}' => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Object(fields));
                }
                b',' => self.pos += 1,
                _ => {
                    return Err(FlowError::invalid(format!(
                        "Expected ',' or '}}' in JSON object at position {}.",
                        self.char_pos()
                    )));
                }
            }
        }
    }

    fn parse_array(&mut self) -> FlowResult<JsonVal<'a>> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(FlowError::invalid(format!(
                "JSON nesting depth exceeds {}.",
                MAX_DEPTH
            )));
        }
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.pos < self.end && self.bytes[self.pos] == b']' {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            if self.pos >= self.end {
                return Err(FlowError::invalid("Unterminated JSON array."));
            }
            match self.bytes[self.pos] {
                b']' => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Array(items));
                }
                b',' => self.pos += 1,
                _ => {
                    return Err(FlowError::invalid(format!(
                        "Expected ',' or ']' in JSON array at position {}.",
                        self.char_pos()
                    )));
                }
            }
        }
    }

    fn parse_string(&mut self) -> FlowResult<Cow<'a, str>> {
        self.pos += 1; // '"'
        let fast_start = self.pos;
        while self.pos < self.end {
            let b = self.bytes[self.pos];
            if b == b'"' {
                let s = &self.src[fast_start..self.pos];
                self.pos += 1;
                return Ok(Cow::Borrowed(s));
            }
            if b == b'\\' {
                break;
            }
            if b < 0x20 {
                return Err(FlowError::invalid(format!(
                    "Unescaped control character in JSON string at position {}.",
                    self.char_pos()
                )));
            }
            self.pos += 1;
        }
        if self.pos >= self.end {
            return Err(FlowError::invalid("Unterminated JSON string."));
        }

        let mut out = String::with_capacity(self.pos - fast_start + 16);
        out.push_str(&self.src[fast_start..self.pos]);
        while self.pos < self.end {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(Cow::Owned(out));
            }
            if b < 0x20 {
                return Err(FlowError::invalid(format!(
                    "Unescaped control character in JSON string at position {}.",
                    self.char_pos()
                )));
            }
            if b != b'\\' {
                let c = self.src[self.pos..].chars().next().unwrap();
                out.push(c);
                self.pos += c.len_utf8();
                continue;
            }
            self.pos += 1;
            if self.pos >= self.end {
                return Err(FlowError::invalid("Unterminated JSON escape sequence."));
            }
            let esc_pos = self.pos;
            let esc = self.bytes[self.pos];
            self.pos += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000C}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let cu = self.parse_hex4()?;
                    if cu == 0 {
                        return Err(FlowError::invalid(
                            "JSON strings cannot contain null characters.",
                        ));
                    }
                    if (0xD800..=0xDBFF).contains(&cu) {
                        if self.pos + 6 > self.end
                            || self.bytes[self.pos] != b'\\'
                            || self.bytes[self.pos + 1] != b'u'
                        {
                            return Err(FlowError::invalid("Invalid JSON Unicode surrogate pair."));
                        }
                        self.pos += 2;
                        let low = self.parse_hex4()?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return Err(FlowError::invalid("Invalid JSON Unicode surrogate pair."));
                        }
                        let cp = 0x10000 + (((cu as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                        let ch = char::from_u32(cp).ok_or_else(|| {
                            FlowError::invalid("Invalid JSON Unicode surrogate pair.")
                        })?;
                        out.push(ch);
                    } else if (0xDC00..=0xDFFF).contains(&cu) {
                        return Err(FlowError::invalid("Invalid JSON Unicode surrogate pair."));
                    } else {
                        out.push(char::from_u32(cu as u32).unwrap());
                    }
                }
                _ => {
                    return Err(FlowError::invalid(format!(
                        "Invalid JSON escape '\\{}'.",
                        self.peek_char_at(esc_pos)
                    )));
                }
            }
        }
        Err(FlowError::invalid("Unterminated JSON string."))
    }

    fn parse_hex4(&mut self) -> FlowResult<u16> {
        if self.pos + 4 > self.end {
            return Err(FlowError::invalid("Incomplete JSON \\u escape sequence."));
        }
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.bytes[self.pos];
            self.pos += 1;
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => {
                    return Err(FlowError::invalid(
                        "Invalid hexadecimal digit in JSON \\u escape.",
                    ));
                }
            };
            val = (val << 4) | d;
        }
        Ok(val)
    }

    fn parse_number(&mut self) -> FlowResult<&'a str> {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
            if self.pos >= self.end {
                return Err(FlowError::invalid("Invalid JSON number."));
            }
        }
        match self.bytes[self.pos] {
            b'0' => {
                self.pos += 1;
                if self.pos < self.end && self.bytes[self.pos].is_ascii_digit() {
                    return Err(FlowError::invalid(
                        "Leading zeros are not allowed in JSON numbers.",
                    ));
                }
            }
            b'1'..=b'9' => {
                self.pos += 1;
                while self.pos < self.end && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return Err(FlowError::invalid("Invalid JSON number.")),
        }
        if self.pos < self.end && self.bytes[self.pos] == b'.' {
            self.pos += 1;
            if self.pos >= self.end || !self.bytes[self.pos].is_ascii_digit() {
                return Err(FlowError::invalid(
                    "Invalid fractional part in JSON number.",
                ));
            }
            while self.pos < self.end && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos < self.end && (self.bytes[self.pos] == b'e' || self.bytes[self.pos] == b'E') {
            self.pos += 1;
            if self.pos < self.end
                && (self.bytes[self.pos] == b'+' || self.bytes[self.pos] == b'-')
            {
                self.pos += 1;
            }
            if self.pos >= self.end || !self.bytes[self.pos].is_ascii_digit() {
                return Err(FlowError::invalid("Invalid exponent in JSON number."));
            }
            while self.pos < self.end && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        Ok(&self.src[start..self.pos])
    }
}

fn read_json(text: &str, path: &str, cancel: &CancelFlag) -> FlowResult<Table> {
    let mut parser = JsonParser::new(text, 0, text.len(), cancel);
    let root = parser.parse_root()?;
    let segments = parse_path(path, true)?;

    if let Some(segs) = segments {
        let target = navigate_json(&root, &segs, path)?;
        return match target {
            JsonVal::Array(items) => json_array_to_table(
                items,
                &format!("JSON array at path \"{}\"", path),
                cancel,
            ),
            JsonVal::Object(fields) => json_objects_to_table(&[fields.as_slice()], cancel),
            _ => Err(FlowError::invalid(format!(
                "Path \"{}\" does not point to an object or array of objects.",
                path
            ))),
        };
    }

    match &root {
        JsonVal::Array(items) => json_array_to_table(items, "JSON array", cancel),
        JsonVal::Object(fields) => {
            if let Some(arr) = discover_json_object_array(&root, cancel)? {
                let objs: Vec<&[(Cow<'_, str>, JsonVal<'_>)]> = arr
                    .iter()
                    .map(|v| match v {
                        JsonVal::Object(f) => f.as_slice(),
                        _ => unreachable!(),
                    })
                    .collect();
                json_objects_to_table(&objs, cancel)
            } else {
                json_objects_to_table(&[fields.as_slice()], cancel)
            }
        }
        _ => Err(FlowError::invalid(
            "JSON root must be an array of objects or an object.",
        )),
    }
}

fn navigate_json<'a>(
    root: &'a JsonVal<'a>,
    segments: &[&str],
    raw_path: &str,
) -> FlowResult<&'a JsonVal<'a>> {
    let mut cur = root;
    for &seg in segments {
        let JsonVal::Object(fields) = cur else {
            return Err(FlowError::invalid(format!(
                "Path \"{}\" was not found.",
                raw_path
            )));
        };
        let Some((_, next)) = fields.iter().find(|(k, _)| k.as_ref() == seg) else {
            return Err(FlowError::invalid(format!(
                "Path \"{}\" was not found.",
                raw_path
            )));
        };
        cur = next;
    }
    Ok(cur)
}

fn is_non_empty_array_of_objects(val: &JsonVal<'_>) -> bool {
    let JsonVal::Array(items) = val else {
        return false;
    };
    if items.is_empty() {
        return false;
    }
    let mut any_field = false;
    for item in items {
        let JsonVal::Object(fields) = item else {
            return false;
        };
        if !fields.is_empty() {
            any_field = true;
        }
    }
    any_field
}

fn discover_json_object_array<'a>(
    root: &'a JsonVal<'a>,
    cancel: &CancelFlag,
) -> FlowResult<Option<&'a [JsonVal<'a>]>> {
    let mut queue = VecDeque::new();
    queue.push_back(root);
    let mut visited = 0usize;
    while let Some(node) = queue.pop_front() {
        if visited >= MAX_BFS_OBJECTS {
            break;
        }
        cancel.check()?;
        visited += 1;
        if let JsonVal::Object(fields) = node {
            for (_, v) in fields {
                if is_non_empty_array_of_objects(v) {
                    if let JsonVal::Array(items) = v {
                        return Ok(Some(items.as_slice()));
                    }
                }
                if matches!(v, JsonVal::Object(_)) && visited + queue.len() < MAX_BFS_OBJECTS {
                    queue.push_back(v);
                }
            }
        }
    }
    Ok(None)
}

fn json_array_to_table(
    items: &[JsonVal<'_>],
    label: &str,
    cancel: &CancelFlag,
) -> FlowResult<Table> {
    if items.is_empty() {
        return Err(FlowError::invalid(format!(
            "{} is empty; no columns could be inferred.",
            label
        )));
    }
    if items.len() > MAX_ROWS {
        return Err(FlowError::invalid(
            "Use a smaller table. Each step supports 100,000 rows and 2,000,000 cells.",
        ));
    }
    let mut objs = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        if (i & 1023) == 0 {
            cancel.check()?;
        }
        match item {
            JsonVal::Object(fields) => objs.push(fields.as_slice()),
            _ => {
                return Err(FlowError::invalid(format!(
                    "{} must contain JSON objects.",
                    label
                )));
            }
        }
    }
    json_objects_to_table(&objs, cancel)
}

fn json_objects_to_table(
    objects: &[&[(Cow<'_, str>, JsonVal<'_>)]],
    cancel: &CancelFlag,
) -> FlowResult<Table> {
    if objects.is_empty() {
        return Err(FlowError::invalid("No JSON records found."));
    }
    if objects.len() > MAX_ROWS {
        return Err(FlowError::invalid(
            "Use a smaller table. Each step supports 100,000 rows and 2,000,000 cells.",
        ));
    }

    let mut headers: Vec<String> = Vec::new();
    let mut header_idx: AHashMap<String, usize> = AHashMap::new();
    for (r, fields) in objects.iter().enumerate() {
        if (r & 511) == 0 {
            cancel.check()?;
        }
        for (k, _) in *fields {
            if !header_idx.contains_key(k.as_ref()) {
                if headers.len() >= MAX_COLUMNS {
                    return Err(FlowError::invalid("A table must have 1–128 columns."));
                }
                header_idx.insert(k.to_string(), headers.len());
                headers.push(k.to_string());
            }
        }
    }
    if headers.is_empty() {
        return Err(FlowError::invalid(
            "No columns could be inferred from JSON records.",
        ));
    }
    if objects.len() * headers.len() > MAX_CELLS {
        return Err(FlowError::invalid(
            "Use a smaller table. Each step supports 100,000 rows and 2,000,000 cells.",
        ));
    }

    let width = headers.len();
    let mut table = Table::with_capacity(&headers, objects.len(), objects.len() * width * 8)?;
    let mut row_vals: Vec<Option<usize>> = vec![None; width];
    let mut scratch = String::new();
    let mut owned_cells: Vec<String> = Vec::new();

    for (r, fields) in objects.iter().enumerate() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        row_vals.fill(None);
        for (fi, (k, _)) in fields.iter().enumerate() {
            row_vals[header_idx[k.as_ref()]] = Some(fi);
        }
        owned_cells.clear();
        let mut guard = table.start_row()?;
        for &slot in &row_vals {
            match slot {
                None => table.push_stream_cell(&mut guard, "")?,
                Some(fi) => {
                    let v = &fields[fi].1;
                    match v {
                        JsonVal::Null => table.push_stream_cell(&mut guard, "")?,
                        JsonVal::Bool(b) => {
                            table.push_stream_cell(&mut guard, if *b { "true" } else { "false" })?
                        }
                        JsonVal::Number(s) => table.push_stream_cell(&mut guard, s)?,
                        JsonVal::Str(s) => table.push_stream_cell(&mut guard, s.as_ref())?,
                        _ => {
                            scratch.clear();
                            append_compact_json(v, &mut scratch, 0)?;
                            table.push_stream_cell(&mut guard, &scratch)?;
                        }
                    }
                }
            }
        }
        table.finish_row(guard)?;
    }
    Ok(table)
}

fn read_jsonl(text: &str, path: &str, cancel: &CancelFlag) -> FlowResult<Table> {
    let segments = parse_path(path, true)?;
    let mut headers: Vec<String> = Vec::new();
    let mut header_idx: AHashMap<String, usize> = AHashMap::new();
    // Store each flattened row into a compact temporary byte arena + per-row (col, start, len) spans
    // so we drop each line's JsonVal immediately (tiny peak memory!).
    let mut arena: Vec<u8> = Vec::with_capacity(text.len() / 2);
    let mut row_spans: Vec<(u32, u32)> = Vec::new(); // (start_idx, end_idx) in `entries`
    let mut entries: Vec<(u16, u32, u32)> = Vec::new(); // (col, byte_start, byte_end)
    let mut scratch = String::new();

    let bytes = text.as_bytes();
    let mut pos = 0usize;
    let mut line_no = 0usize;
    while pos < bytes.len() {
        if (line_no & 255) == 0 {
            cancel.check()?;
        }
        line_no += 1;
        let line_start = pos;
        let line_end = match bytes[pos..].iter().position(|&b| b == b'\n') {
            Some(rel) => {
                pos = line_start + rel + 1;
                let mut e = line_start + rel;
                if e > line_start && bytes[e - 1] == b'\r' {
                    e -= 1;
                }
                e
            }
            None => {
                pos = bytes.len();
                let mut e = bytes.len();
                if e > line_start && bytes[e - 1] == b'\r' {
                    e -= 1;
                }
                e
            }
        };
        if text[line_start..line_end].trim().is_empty() {
            continue;
        }
        let mut parser = JsonParser::new(text, line_start, line_end, cancel);
        let parsed = parser
            .parse_root()
            .map_err(|e| FlowError::invalid(format!("JSONL line {}: {}", line_no, e)))?;
        let target = if let Some(ref segs) = segments {
            navigate_json(&parsed, segs, path)
                .map_err(|e| FlowError::invalid(format!("JSONL line {}: {}", line_no, e)))?
        } else {
            &parsed
        };
        let JsonVal::Object(fields) = target else {
            return Err(FlowError::invalid(format!(
                "JSONL line {} must evaluate to a JSON object.",
                line_no
            )));
        };
        if row_spans.len() >= MAX_ROWS {
            return Err(FlowError::invalid(
                "Use a smaller table. Each step supports 100,000 rows and 2,000,000 cells.",
            ));
        }

        let entry_start = entries.len() as u32;
        for (k, v) in fields {
            let col = if let Some(&c) = header_idx.get(k.as_ref()) {
                c
            } else {
                if headers.len() >= MAX_COLUMNS {
                    return Err(FlowError::invalid("A table must have 1–128 columns."));
                }
                let c = headers.len();
                header_idx.insert(k.to_string(), c);
                headers.push(k.to_string());
                c
            };
            let b_start = arena.len() as u32;
            match v {
                JsonVal::Null => {}
                JsonVal::Bool(b) => arena.extend_from_slice(if *b { b"true" } else { b"false" }),
                JsonVal::Number(s) => arena.extend_from_slice(s.as_bytes()),
                JsonVal::Str(s) => arena.extend_from_slice(s.as_bytes()),
                _ => {
                    scratch.clear();
                    append_compact_json(v, &mut scratch, 0)?;
                    arena.extend_from_slice(scratch.as_bytes());
                }
            }
            let b_end = arena.len() as u32;
            entries.push((col as u16, b_start, b_end));
        }
        let entry_end = entries.len() as u32;
        row_spans.push((entry_start, entry_end));
        if row_spans.len() * headers.len().max(1) > MAX_CELLS {
            return Err(FlowError::invalid(
                "Use a smaller table. Each step supports 100,000 rows and 2,000,000 cells.",
            ));
        }
    }

    if row_spans.is_empty() {
        return Err(FlowError::invalid("JSONL input contains no records."));
    }
    if headers.is_empty() {
        return Err(FlowError::invalid(
            "No columns could be inferred from JSON records.",
        ));
    }
    if row_spans.len() * headers.len() > MAX_CELLS {
        return Err(FlowError::invalid(
            "Use a smaller table. Each step supports 100,000 rows and 2,000,000 cells.",
        ));
    }

    let width = headers.len();
    let mut table = Table::with_capacity(&headers, row_spans.len(), arena.len())?;
    let mut cell_bounds: Vec<(u32, u32)> = vec![(0, 0); width];
    for (r, &(es, ee)) in row_spans.iter().enumerate() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        cell_bounds.fill((0, 0));
        for &(col, bs, be) in &entries[es as usize..ee as usize] {
            cell_bounds[col as usize] = (bs, be);
        }
        let mut guard = table.start_row()?;
        for &(bs, be) in &cell_bounds {
            let s = unsafe { std::str::from_utf8_unchecked(&arena[bs as usize..be as usize]) };
            table.push_stream_cell(&mut guard, s)?;
        }
        table.finish_row(guard)?;
    }
    Ok(table)
}

fn append_compact_json(val: &JsonVal<'_>, out: &mut String, depth: usize) -> FlowResult<()> {
    if depth > MAX_DEPTH {
        return Err(FlowError::invalid(format!(
            "JSON nesting depth exceeds {}.",
            MAX_DEPTH
        )));
    }
    match val {
        JsonVal::Null => out.push_str("null"),
        JsonVal::Bool(true) => out.push_str("true"),
        JsonVal::Bool(false) => out.push_str("false"),
        JsonVal::Number(s) => out.push_str(s),
        JsonVal::Str(s) => append_json_escaped(s, out),
        JsonVal::Array(items) => {
            out.push('[');
            for (i, it) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                append_compact_json(it, out, depth + 1)?;
            }
            out.push(']');
        }
        JsonVal::Object(fields) => {
            out.push('{');
            for (i, (k, v)) in fields.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                append_json_escaped(k, out);
                out.push(':');
                append_compact_json(v, out, depth + 1)?;
            }
            out.push('}');
        }
    }
    if out.len() > MAX_CELL * 4 && out.encode_utf16().count() > MAX_CELL {
        return Err(FlowError::invalid(
            "The result is too large. Each step supports 16 million characters and 262,144 per cell.",
        ));
    }
    Ok(())
}

fn append_json_escaped(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_json_str<W: Write>(w: &mut W, value: &str) -> std::io::Result<()> {
    w.write_all(b"\"")?;
    let bytes = value.as_bytes();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b >= 0x20 && b != b'"' && b != b'\\' {
            continue;
        }
        if i > start {
            w.write_all(&bytes[start..i])?;
        }
        match b {
            b'"' => w.write_all(b"\\\"")?,
            b'\\' => w.write_all(b"\\\\")?,
            0x08 => w.write_all(b"\\b")?,
            0x0C => w.write_all(b"\\f")?,
            b'\n' => w.write_all(b"\\n")?,
            b'\r' => w.write_all(b"\\r")?,
            b'\t' => w.write_all(b"\\t")?,
            _ => {
                let hex = format!("\\u{:04x}", b);
                w.write_all(hex.as_bytes())?;
            }
        }
        start = i + 1;
    }
    if start < bytes.len() {
        w.write_all(&bytes[start..])?;
    }
    w.write_all(b"\"")
}

fn write_json<W: Write>(stream: &mut W, data: &Table, cancel: &CancelFlag) -> FlowResult<()> {
    let mut w = BufWriter::with_capacity(65536, stream);
    w.write_all(b"[")?;
    let cols = data.col_count();
    let headers = data.headers();
    for r in 0..data.row_count() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        if r > 0 {
            w.write_all(b",")?;
        }
        w.write_all(b"{")?;
        for c in 0..cols {
            if c > 0 {
                w.write_all(b",")?;
            }
            write_json_str(&mut w, &headers[c])?;
            w.write_all(b":")?;
            write_json_str(&mut w, data.cell(r, c))?;
        }
        w.write_all(b"}")?;
    }
    w.write_all(b"]")?;
    w.flush()?;
    Ok(())
}

fn write_jsonl<W: Write>(stream: &mut W, data: &Table, cancel: &CancelFlag) -> FlowResult<()> {
    let mut w = BufWriter::with_capacity(65536, stream);
    let cols = data.col_count();
    let headers = data.headers();
    for r in 0..data.row_count() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        w.write_all(b"{")?;
        for c in 0..cols {
            if c > 0 {
                w.write_all(b",")?;
            }
            write_json_str(&mut w, &headers[c])?;
            w.write_all(b":")?;
            write_json_str(&mut w, data.cell(r, c))?;
        }
        w.write_all(b"}\n")?;
    }
    w.flush()?;
    Ok(())
}

// =========================================================================
// Streaming UTF-8 XML reader & writer via quick-xml
// =========================================================================

struct XmlPathStats {
    segments: Vec<String>,
    depth: usize,
    count: usize,
    has_attrs: bool,
    has_children: bool,
    has_grandchildren: bool,
}

fn local_name_str(name: &[u8]) -> &str {
    let slice = match name.iter().rposition(|&b| b == b':') {
        Some(i) => &name[i + 1..],
        None => name,
    };
    std::str::from_utf8(slice).unwrap_or("")
}

fn has_data_attrs(e: &BytesStart<'_>) -> bool {
    for attr in e.attributes().flatten() {
        let key = attr.key.as_ref();
        if key == b"xmlns" || key.starts_with(b"xmlns:") || key == b"header" {
            continue;
        }
        return true;
    }
    false
}

fn detect_xml_record_path(text: &str, cancel: &CancelFlag) -> FlowResult<Vec<String>> {
    let mut reader = XmlReader::from_str(text);
    reader.config_mut().check_end_names = true;

    let mut stats_by_path: AHashMap<String, usize> = AHashMap::new();
    let mut stats: Vec<XmlPathStats> = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut key_stack: Vec<String> = Vec::new();
    let mut nodes = 0usize;

    loop {
        if (nodes & 1023) == 0 {
            cancel.check()?;
        }
        nodes += 1;
        match reader.read_event() {
            Ok(Event::DocType(_)) => {
                return Err(FlowError::invalid("Invalid XML: DTDs are prohibited."));
            }
            Ok(Event::Start(e)) => {
                if stack.len() >= MAX_DEPTH {
                    return Err(FlowError::invalid(format!(
                        "XML nesting depth exceeds {}.",
                        MAX_DEPTH
                    )));
                }
                let lname = local_name_str(e.name().as_ref()).to_string();
                let key = if let Some(prev) = key_stack.last() {
                    format!("{}/{}", prev, lname)
                } else {
                    lname.clone()
                };
                stack.push(lname);
                key_stack.push(key.clone());

                let idx = if let Some(&i) = stats_by_path.get(&key) {
                    Some(i)
                } else if stats.len() < MAX_XML_PATHS {
                    let i = stats.len();
                    stats.push(XmlPathStats {
                        segments: stack.clone(),
                        depth: stack.len() - 1,
                        count: 0,
                        has_attrs: false,
                        has_children: false,
                        has_grandchildren: false,
                    });
                    stats_by_path.insert(key, i);
                    Some(i)
                } else {
                    None
                };
                if let Some(i) = idx {
                    stats[i].count += 1;
                    if !stats[i].has_attrs && has_data_attrs(&e) {
                        stats[i].has_attrs = true;
                    }
                }
                if key_stack.len() >= 2 {
                    if let Some(&pi) = stats_by_path.get(&key_stack[key_stack.len() - 2]) {
                        stats[pi].has_children = true;
                    }
                }
                if key_stack.len() >= 3 {
                    if let Some(&gi) = stats_by_path.get(&key_stack[key_stack.len() - 3]) {
                        stats[gi].has_grandchildren = true;
                    }
                }
            }
            Ok(Event::Empty(e)) => {
                if stack.len() >= MAX_DEPTH {
                    return Err(FlowError::invalid(format!(
                        "XML nesting depth exceeds {}.",
                        MAX_DEPTH
                    )));
                }
                let lname = local_name_str(e.name().as_ref()).to_string();
                let key = if let Some(prev) = key_stack.last() {
                    format!("{}/{}", prev, lname)
                } else {
                    lname.clone()
                };
                stack.push(lname);
                key_stack.push(key.clone());
                let idx = if let Some(&i) = stats_by_path.get(&key) {
                    Some(i)
                } else if stats.len() < MAX_XML_PATHS {
                    let i = stats.len();
                    stats.push(XmlPathStats {
                        segments: stack.clone(),
                        depth: stack.len() - 1,
                        count: 0,
                        has_attrs: false,
                        has_children: false,
                        has_grandchildren: false,
                    });
                    stats_by_path.insert(key, i);
                    Some(i)
                } else {
                    None
                };
                if let Some(i) = idx {
                    stats[i].count += 1;
                    if !stats[i].has_attrs && has_data_attrs(&e) {
                        stats[i].has_attrs = true;
                    }
                }
                if key_stack.len() >= 2 {
                    if let Some(&pi) = stats_by_path.get(&key_stack[key_stack.len() - 2]) {
                        stats[pi].has_children = true;
                    }
                }
                if key_stack.len() >= 3 {
                    if let Some(&gi) = stats_by_path.get(&key_stack[key_stack.len() - 3]) {
                        stats[gi].has_grandchildren = true;
                    }
                }
                stack.pop();
                key_stack.pop();
            }
            Ok(Event::End(_)) => {
                stack.pop();
                key_stack.pop();
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(FlowError::invalid(format!("Invalid XML: {}", e))),
            _ => {}
        }
    }

    if stats.is_empty() {
        return Err(FlowError::invalid("XML contains no elements."));
    }
    if let Some(best) = stats
        .iter()
        .filter(|s| s.depth >= 1 && s.count >= 2 && (s.has_children || s.has_attrs))
        .min_by_key(|s| s.depth)
    {
        return Ok(best.segments.clone());
    }
    if let Some(best) = stats
        .iter()
        .filter(|s| s.depth >= 1 && (s.has_children || s.has_attrs) && !s.has_grandchildren)
        .min_by_key(|s| s.depth)
    {
        return Ok(best.segments.clone());
    }
    if stats[0].has_children || stats[0].has_attrs {
        return Ok(stats[0].segments.clone());
    }
    Err(FlowError::invalid(
        "XML contains no tabular records or columns.",
    ))
}

fn read_xml(text: &str, path: &str, cancel: &CancelFlag) -> FlowResult<Table> {
    let explicit = parse_path(path, false)?;
    match explicit {
        None => {
            let target = detect_xml_record_path(text, cancel)?;
            let target_refs: Vec<&str> = target.iter().map(String::as_str).collect();
            try_extract_xml(text, &target_refs, true, false, cancel)?
                .ok_or_else(|| FlowError::invalid("XML contains no tabular records."))
        }
        Some(segs) if segs.len() == 1 => {
            if let Some(t) = try_extract_xml(text, &segs, false, true, cancel)? {
                return Ok(t);
            }
            if let Some(t) = try_extract_xml(text, &segs, true, false, cancel)? {
                return Ok(t);
            }
            Err(FlowError::invalid(format!(
                "XML path \"{}\" was not found.",
                path
            )))
        }
        Some(segs) => try_extract_xml(text, &segs, true, true, cancel)?.ok_or_else(|| {
            FlowError::invalid(format!("XML path \"{}\" was not found.", path))
        }),
    }
}

fn matches_xml_target(
    stack: &[String],
    target: &[&str],
    match_full: bool,
    match_rel: bool,
) -> bool {
    if match_full && stack.len() == target.len() && stack.iter().zip(target).all(|(a, b)| a == b) {
        return true;
    }
    if match_rel
        && stack.len() == target.len() + 1
        && stack[1..].iter().zip(target).all(|(a, b)| a == b)
    {
        return true;
    }
    false
}

fn try_extract_xml(
    text: &str,
    target: &[&str],
    match_full: bool,
    match_rel: bool,
    cancel: &CancelFlag,
) -> FlowResult<Option<Table>> {
    let mut reader = XmlReader::from_str(text);
    reader.config_mut().check_end_names = true;

    let mut headers: Vec<String> = Vec::new();
    let mut header_idx: AHashMap<String, usize> = AHashMap::new();
    let mut arena: Vec<u8> = Vec::with_capacity(text.len() / 2);
    let mut row_spans: Vec<(u32, u32)> = Vec::new();
    let mut entries: Vec<(u16, u32, u32)> = Vec::new();

    let mut stack: Vec<String> = Vec::new();
    let mut seen: AHashSet<String> = AHashSet::new();
    let mut attrs_buf: Vec<(String, String)> = Vec::new();
    let mut field_buf: String = String::new();
    let mut total_chars = 0usize;
    let mut nodes = 0usize;

    loop {
        if (nodes & 1023) == 0 {
            cancel.check()?;
        }
        nodes += 1;
        match reader.read_event() {
            Ok(Event::DocType(_)) => {
                return Err(FlowError::invalid("Invalid XML: DTDs are prohibited."));
            }
            Ok(Event::Start(e)) => {
                if stack.len() >= MAX_DEPTH {
                    return Err(FlowError::invalid(format!(
                        "XML nesting depth exceeds {}.",
                        MAX_DEPTH
                    )));
                }
                stack.push(local_name_str(e.name().as_ref()).to_string());
                if matches_xml_target(&stack, target, match_full, match_rel) {
                    if row_spans.len() >= MAX_ROWS {
                        return Err(FlowError::invalid(
                            "Use a smaller table. Each step supports 100,000 rows and 2,000,000 cells.",
                        ));
                    }
                    extract_xml_record(
                        &mut reader,
                        &e,
                        false,
                        row_spans.len() + 1,
                        &mut headers,
                        &mut header_idx,
                        &mut arena,
                        &mut row_spans,
                        &mut entries,
                        &mut seen,
                        &mut attrs_buf,
                        &mut field_buf,
                        &mut total_chars,
                        cancel,
                    )?;
                    stack.pop();
                }
            }
            Ok(Event::Empty(e)) => {
                if stack.len() >= MAX_DEPTH {
                    return Err(FlowError::invalid(format!(
                        "XML nesting depth exceeds {}.",
                        MAX_DEPTH
                    )));
                }
                stack.push(local_name_str(e.name().as_ref()).to_string());
                if matches_xml_target(&stack, target, match_full, match_rel) {
                    if row_spans.len() >= MAX_ROWS {
                        return Err(FlowError::invalid(
                            "Use a smaller table. Each step supports 100,000 rows and 2,000,000 cells.",
                        ));
                    }
                    extract_xml_record(
                        &mut reader,
                        &e,
                        true,
                        row_spans.len() + 1,
                        &mut headers,
                        &mut header_idx,
                        &mut arena,
                        &mut row_spans,
                        &mut entries,
                        &mut seen,
                        &mut attrs_buf,
                        &mut field_buf,
                        &mut total_chars,
                        cancel,
                    )?;
                }
                stack.pop();
            }
            Ok(Event::End(_)) => {
                stack.pop();
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(FlowError::invalid(format!("Invalid XML: {}", e))),
            _ => {}
        }
    }

    if row_spans.is_empty() {
        return Ok(None);
    }
    if headers.is_empty() {
        return Err(FlowError::invalid("XML records contain no columns."));
    }
    if row_spans.len() * headers.len() > MAX_CELLS {
        return Err(FlowError::invalid(
            "Use a smaller table. Each step supports 100,000 rows and 2,000,000 cells.",
        ));
    }

    let width = headers.len();
    let mut table = Table::with_capacity(&headers, row_spans.len(), arena.len())?;
    let mut cell_bounds = vec![(0u32, 0u32); width];
    for (r, &(es, ee)) in row_spans.iter().enumerate() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        cell_bounds.fill((0, 0));
        for &(col, bs, be) in &entries[es as usize..ee as usize] {
            cell_bounds[col as usize] = (bs, be);
        }
        let mut guard = table.start_row()?;
        for &(bs, be) in &cell_bounds {
            let s = unsafe { std::str::from_utf8_unchecked(&arena[bs as usize..be as usize]) };
            table.push_stream_cell(&mut guard, s)?;
        }
        table.finish_row(guard)?;
    }
    Ok(Some(table))
}

#[allow(clippy::too_many_arguments)]
fn extract_xml_record(
    reader: &mut XmlReader<&[u8]>,
    start_el: &BytesStart<'_>,
    is_empty: bool,
    row_no: usize,
    headers: &mut Vec<String>,
    header_idx: &mut AHashMap<String, usize>,
    arena: &mut Vec<u8>,
    row_spans: &mut Vec<(u32, u32)>,
    entries: &mut Vec<(u16, u32, u32)>,
    seen: &mut AHashSet<String>,
    attrs_buf: &mut Vec<(String, String)>,
    field_buf: &mut String,
    total_chars: &mut usize,
    cancel: &CancelFlag,
) -> FlowResult<()> {
    seen.clear();
    attrs_buf.clear();
    for attr in start_el.attributes() {
        let attr = attr.map_err(|e| FlowError::invalid(format!("Invalid XML: {}", e)))?;
        let key = attr.key.as_ref();
        if key == b"xmlns" || key.starts_with(b"xmlns:") || key == b"header" {
            continue;
        }
        let col = decode_xml_name(local_name_str(key));
        let val = attr
            .unescape_value()
            .map_err(|e| FlowError::invalid(format!("Invalid XML: {}", e)))?;
        attrs_buf.push((col, val.into_owned()));
    }

    let entry_start = entries.len() as u32;
    let mut has_children = false;

    if !is_empty {
        let mut rel_depth = 0usize;
        let mut in_field = false;
        let mut cur_col = String::new();
        let mut ticks = 0usize;
        loop {
            if (ticks & 511) == 0 {
                cancel.check()?;
            }
            ticks += 1;
            match reader.read_event() {
                Ok(Event::DocType(_)) => {
                    return Err(FlowError::invalid("Invalid XML: DTDs are prohibited."));
                }
                Ok(Event::Start(fe)) => {
                    rel_depth += 1;
                    if rel_depth > MAX_DEPTH {
                        return Err(FlowError::invalid(format!(
                            "XML nesting depth exceeds {}.",
                            MAX_DEPTH
                        )));
                    }
                    if rel_depth == 1 {
                        has_children = true;
                        in_field = true;
                        cur_col = xml_field_name(&fe)?;
                        field_buf.clear();
                    }
                }
                Ok(Event::Empty(fe)) => {
                    if rel_depth == 0 {
                        has_children = true;
                        let col_name = xml_field_name(&fe)?;
                        push_xml_cell(
                            &col_name,
                            "",
                            row_no,
                            headers,
                            header_idx,
                            arena,
                            entries,
                            seen,
                            total_chars,
                        )?;
                    }
                }
                Ok(Event::Text(t)) if in_field => {
                    let s = t
                        .unescape()
                        .map_err(|e| FlowError::invalid(format!("Invalid XML: {}", e)))?;
                    if s.contains('\0') {
                        return Err(FlowError::invalid(
                            "Use plain UTF-8 text without null characters.",
                        ));
                    }
                    field_buf.push_str(&s);
                    if field_buf.len() > MAX_CELL * 4 && field_buf.encode_utf16().count() > MAX_CELL
                    {
                        return Err(FlowError::invalid(
                            "The result is too large. Each step supports 16 million characters and 262,144 per cell.",
                        ));
                    }
                }
                Ok(Event::CData(c)) if in_field => {
                    let s = std::str::from_utf8(c.as_ref())
                        .map_err(|_| FlowError::invalid("Use valid UTF-8 text."))?;
                    if s.contains('\0') {
                        return Err(FlowError::invalid(
                            "Use plain UTF-8 text without null characters.",
                        ));
                    }
                    field_buf.push_str(s);
                }
                Ok(Event::End(_)) => {
                    if rel_depth == 0 {
                        break;
                    }
                    if rel_depth == 1 && in_field {
                        push_xml_cell(
                            &cur_col,
                            field_buf,
                            row_no,
                            headers,
                            header_idx,
                            arena,
                            entries,
                            seen,
                            total_chars,
                        )?;
                        in_field = false;
                    }
                    rel_depth -= 1;
                }
                Ok(Event::Eof) => {
                    return Err(FlowError::invalid("Invalid XML: unexpected end of file."));
                }
                Err(e) => return Err(FlowError::invalid(format!("Invalid XML: {}", e))),
                _ => {}
            }
        }
    }

    if !has_children {
        for (col_name, val) in attrs_buf.iter() {
            push_xml_cell(
                col_name,
                val,
                row_no,
                headers,
                header_idx,
                arena,
                entries,
                seen,
                total_chars,
            )?;
        }
    }

    let entry_end = entries.len() as u32;
    row_spans.push((entry_start, entry_end));
    if row_spans.len() * headers.len().max(1) > MAX_CELLS {
        return Err(FlowError::invalid(
            "Use a smaller table. Each step supports 100,000 rows and 2,000,000 cells.",
        ));
    }
    Ok(())
}

fn xml_field_name(e: &BytesStart<'_>) -> FlowResult<String> {
    for attr in e.attributes() {
        let attr = attr.map_err(|err| FlowError::invalid(format!("Invalid XML: {}", err)))?;
        if attr.key.as_ref() == b"header" {
            let v = attr
                .unescape_value()
                .map_err(|err| FlowError::invalid(format!("Invalid XML: {}", err)))?;
            return Ok(v.into_owned());
        }
    }
    Ok(decode_xml_name(local_name_str(e.name().as_ref())))
}

#[allow(clippy::too_many_arguments)]
fn push_xml_cell(
    col_name: &str,
    val: &str,
    row_no: usize,
    headers: &mut Vec<String>,
    header_idx: &mut AHashMap<String, usize>,
    arena: &mut Vec<u8>,
    entries: &mut Vec<(u16, u32, u32)>,
    seen: &mut AHashSet<String>,
    total_chars: &mut usize,
) -> FlowResult<()> {
    if !seen.insert(col_name.to_string()) {
        return Err(FlowError::invalid(format!(
            "Duplicate XML element \"{}\" in row {}.",
            col_name, row_no
        )));
    }
    let ch_len = if val.is_ascii() {
        val.len()
    } else {
        val.encode_utf16().count()
    };
    *total_chars += ch_len;
    if ch_len > MAX_CELL || *total_chars > MAX_TEXT {
        return Err(FlowError::invalid(
            "The result is too large. Each step supports 16 million characters and 262,144 per cell.",
        ));
    }
    let col = if let Some(&c) = header_idx.get(col_name) {
        c
    } else {
        if headers.len() >= MAX_COLUMNS {
            return Err(FlowError::invalid("A table must have 1–128 columns."));
        }
        let c = headers.len();
        header_idx.insert(col_name.to_string(), c);
        headers.push(col_name.to_string());
        c
    };
    let bs = arena.len() as u32;
    arena.extend_from_slice(val.as_bytes());
    let be = arena.len() as u32;
    entries.push((col as u16, bs, be));
    Ok(())
}

fn parse_xml_hex(bytes: &[u8], i: usize) -> Option<(u32, usize)> {
    if i + 7 > bytes.len() || bytes[i] != b'_' || bytes[i + 1] != b'x' {
        return None;
    }
    let mut val: u32 = 0;
    let mut digits = 0usize;
    while digits < 6 && i + 2 + digits < bytes.len() {
        let b = bytes[i + 2 + digits];
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u32,
            b'a'..=b'f' => (b - b'a' + 10) as u32,
            b'A'..=b'F' => (b - b'A' + 10) as u32,
            _ => break,
        };
        val = (val << 4) | d;
        digits += 1;
    }
    if digits >= 4 && i + 2 + digits < bytes.len() && bytes[i + 2 + digits] == b'_' {
        Some((val, digits + 3))
    } else {
        None
    }
}

fn decode_xml_name(name: &str) -> String {
    if !name.contains("_x") {
        return name.to_string();
    }
    let bytes = name.as_bytes();
    let mut out = String::with_capacity(name.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some((code, len)) = parse_xml_hex(bytes, i) {
            if (0xD800..=0xDBFF).contains(&code) {
                if let Some((low, low_len)) = parse_xml_hex(bytes, i + len) {
                    if (0xDC00..=0xDFFF).contains(&low) {
                        let cp = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                            i += len + low_len;
                            continue;
                        }
                    }
                }
            } else if code != 0 {
                if let Some(ch) = char::from_u32(code) {
                    out.push(ch);
                    i += len;
                    continue;
                }
            }
        }
        let ch = name[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn encode_xml_name(header: &str) -> String {
    let mut out = String::with_capacity(header.len());
    for (idx, ch) in header.chars().enumerate() {
        let valid = if idx == 0 {
            ch.is_ascii_alphabetic() || ch == '_'
        } else {
            ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.'
        };
        if valid {
            out.push(ch);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "_x{:04X}_", ch as u32);
        }
    }
    if out == "xmlns" {
        return "_x0078_mlns".to_string();
    }
    out
}

fn validate_xml_chars(s: &str) -> FlowResult<()> {
    for ch in s.chars() {
        let cp = ch as u32;
        let ok = cp == 0x9
            || cp == 0xA
            || cp == 0xD
            || (0x20..=0xD7FF).contains(&cp)
            || (0xE000..=0xFFFD).contains(&cp)
            || (0x10000..=0x10FFFF).contains(&cp);
        if !ok {
            return Err(FlowError::invalid(
                "XML cannot contain null or invalid XML 1.0 control characters.",
            ));
        }
    }
    Ok(())
}

fn write_xml<W: Write>(stream: &mut W, data: &Table, cancel: &CancelFlag) -> FlowResult<()> {
    let cols = data.col_count();
    for h in data.headers() {
        validate_xml_chars(h)?;
    }
    for r in 0..data.row_count() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        for c in 0..cols {
            validate_xml_chars(data.cell(r, c))?;
        }
    }

    let mut w = BufWriter::with_capacity(65536, stream);
    let encoded: Vec<(String, bool)> = data
        .headers()
        .iter()
        .map(|h| {
            let enc = encode_xml_name(h);
            let need_attr = enc != *h || h.contains("_x");
            (enc, need_attr)
        })
        .collect();

    w.write_all(b"<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<rows>")?;
    let mut xml_w = quick_xml::Writer::new(&mut w);
    for r in 0..data.row_count() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        xml_w.get_mut().write_all(b"\n  <row>")?;
        for c in 0..cols {
            xml_w.get_mut().write_all(b"\n    ")?;
            let (ref tag, need_attr) = encoded[c];
            let mut start = BytesStart::new(tag.as_str());
            if need_attr {
                start.push_attribute(("header", data.headers()[c].as_str()));
            }
            xml_w
                .write_event(Event::Start(start))
                .map_err(|e| FlowError::io(e.to_string()))?;
            let val = data.cell(r, c);
            if !val.is_empty() {
                xml_w
                    .write_event(Event::Text(BytesText::new(val)))
                    .map_err(|e| FlowError::io(e.to_string()))?;
            }
            xml_w
                .write_event(Event::End(BytesEnd::new(tag.as_str())))
                .map_err(|e| FlowError::io(e.to_string()))?;
        }
        xml_w.get_mut().write_all(b"\n  </row>")?;
    }
    xml_w.get_mut().write_all(b"\n</rows>")?;
    w.flush()?;
    Ok(())
}
