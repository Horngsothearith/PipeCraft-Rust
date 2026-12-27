use crate::error::{CancelFlag, FlowError, FlowResult};
use crate::table::{Table, MAX_CELL, MAX_COLUMNS};
use ahash::AHashMap;
use quick_xml::events::Event;
use quick_xml::Reader as XmlReader;
use std::borrow::Cow;
use std::io::{BufReader, BufWriter, Cursor, Read, Seek, Write};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

pub const MAX_ENTRIES: usize = 256;
pub const MAX_ENTRY_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_SHARED_STRINGS: usize = 2_000_000;

const NS_MAIN: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const NS_REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const NS_PKG_REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const NS_CONTENT_TYPES: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
const TYPE_OFFICE_DOC: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument";
const TYPE_WORKSHEET: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet";

struct BoundedReader<'a, R: Read> {
    inner: R,
    entry_read: u64,
    total_read: &'a mut u64,
    cancel: &'a CancelFlag,
}

impl<'a, R: Read> Read for BoundedReader<'a, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.is_canceled() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "canceled",
            ));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let entry_rem = MAX_ENTRY_BYTES.saturating_sub(self.entry_read);
        let total_rem = MAX_TOTAL_BYTES.saturating_sub(*self.total_read);
        let allowed = entry_rem.min(total_rem);
        if allowed == 0 {
            let mut probe = [0u8; 1];
            if self.inner.read(&mut probe)? > 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Excel workbook exceeds maximum decompressed size limits.",
                ));
            }
            return Ok(0);
        }
        let to_read = (buf.len() as u64).min(allowed + 1) as usize;
        let n = self.inner.read(&mut buf[..to_read])?;
        self.entry_read += n as u64;
        *self.total_read += n as u64;
        if self.entry_read > MAX_ENTRY_BYTES || *self.total_read > MAX_TOTAL_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Excel workbook exceeds maximum decompressed size limits.",
            ));
        }
        Ok(n)
    }
}

struct SheetRef {
    name: String,
    rel_id: String,
}

struct RelInfo {
    rel_type: String,
    target: String,
}

pub fn read_xlsx(bytes: &[u8], sheet_name: &str, cancel: &CancelFlag) -> FlowResult<Table> {
    if bytes.is_empty() {
        return Err(FlowError::invalid(
            "Provide a non-empty Excel (.xlsx) workbook.",
        ));
    }
    cancel.check()?;
    let cursor = Cursor::new(bytes);
    let mut archive = ZipArchive::new(cursor)
        .map_err(|e| FlowError::invalid(format!("The Excel workbook archive could not be read: {}", e)))?;

    if archive.len() > MAX_ENTRIES {
        return Err(FlowError::invalid(format!(
            "Excel workbook contains too many archive entries (maximum {}).",
            MAX_ENTRIES
        )));
    }

    let mut entries: AHashMap<String, usize> = AHashMap::with_capacity(archive.len());
    for i in 0..archive.len() {
        cancel.check()?;
        let entry = archive
            .by_index_raw(i)
            .map_err(|e| FlowError::invalid(format!("Invalid archive entry: {}", e)))?;
        if let Some(norm) = normalize_entry_path(entry.name())? {
            let key = norm.to_ascii_lowercase();
            if entries.contains_key(&key) {
                return Err(FlowError::invalid(format!(
                    "Excel workbook contains duplicate archive entry \"{}\".",
                    norm
                )));
            }
            entries.insert(key, i);
        }
    }

    let mut total_bytes = 0u64;
    let mut workbook_path = "xl/workbook.xml".to_string();
    if let Some(&idx) = entries.get("_rels/.rels") {
        let rels = read_relationships(&mut archive, idx, "", &mut total_bytes, cancel)?;
        for rel in rels.values() {
            if rel.rel_type.to_ascii_lowercase().ends_with("/officedocument") {
                workbook_path = rel.target.clone();
                break;
            }
        }
    }

    let wb_idx = *entries
        .get(&workbook_path.to_ascii_lowercase())
        .ok_or_else(|| {
            FlowError::invalid(format!("Excel workbook is missing \"{}\".", workbook_path))
        })?;
    let wb_rels_path = get_rels_path(&workbook_path);
    let wb_rels_idx = *entries
        .get(&wb_rels_path.to_ascii_lowercase())
        .ok_or_else(|| {
            FlowError::invalid(format!("Excel workbook is missing \"{}\".", wb_rels_path))
        })?;

    let wb_rels = read_relationships(
        &mut archive,
        wb_rels_idx,
        &workbook_path,
        &mut total_bytes,
        cancel,
    )?;
    let sheets = read_workbook_sheets(&mut archive, wb_idx, &mut total_bytes, cancel)?;
    if sheets.is_empty() {
        return Err(FlowError::invalid("Excel workbook contains no worksheets."));
    }
    let selected = select_sheet(&sheets, sheet_name)?;
    let sheet_rel = wb_rels.get(&selected.rel_id).ok_or_else(|| {
        FlowError::invalid(format!(
            "Worksheet \"{}\" is missing its relationship target.",
            selected.name
        ))
    })?;
    if !sheet_rel.rel_type.is_empty()
        && !sheet_rel.rel_type.to_ascii_lowercase().ends_with("/worksheet")
    {
        return Err(FlowError::invalid(format!(
            "Sheet \"{}\" is not a standard worksheet.",
            selected.name
        )));
    }
    let sheet_idx = *entries
        .get(&sheet_rel.target.to_ascii_lowercase())
        .ok_or_else(|| {
            FlowError::invalid(format!(
                "Worksheet part \"{}\" was not found in the workbook.",
                sheet_rel.target
            ))
        })?;

    let mut ss_idx = None;
    for rel in wb_rels.values() {
        if rel.rel_type.to_ascii_lowercase().ends_with("/sharedstrings") {
            let idx = *entries
                .get(&rel.target.to_ascii_lowercase())
                .ok_or_else(|| {
                    FlowError::invalid(format!(
                        "Shared strings part \"{}\" was not found in the workbook.",
                        rel.target
                    ))
                })?;
            ss_idx = Some(idx);
            break;
        }
    }
    if ss_idx.is_none() {
        let fallback = combine_part_path(&workbook_path, "sharedStrings.xml");
        ss_idx = entries.get(&fallback.to_ascii_lowercase()).copied();
    }

    let shared_strings = if let Some(idx) = ss_idx {
        Some(read_shared_strings(&mut archive, idx, &mut total_bytes, cancel)?)
    } else {
        None
    };

    read_worksheet(
        &mut archive,
        sheet_idx,
        shared_strings.as_deref(),
        &mut total_bytes,
        cancel,
    )
}

fn normalize_entry_path(raw: &str) -> FlowResult<Option<String>> {
    if raw.is_empty() {
        return Err(FlowError::invalid(
            "Excel workbook contains an empty archive entry name.",
        ));
    }
    if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7F) {
        return Err(FlowError::invalid(
            "Excel workbook contains an archive entry with control or null characters.",
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(FlowError::invalid(
            "Excel workbook contains an archive entry with an unsafe leading slash.",
        ));
    }
    if raw.contains(':') {
        return Err(FlowError::invalid(
            "Excel workbook contains an archive entry with a drive letter or colon.",
        ));
    }
    let is_dir = raw.ends_with('/') || raw.ends_with('\\');
    let trimmed = if is_dir { &raw[..raw.len() - 1] } else { raw };
    if trimmed.is_empty() {
        return Err(FlowError::invalid(
            "Excel workbook contains an invalid archive entry name.",
        ));
    }
    let parts: Vec<&str> = trimmed.split(['/', '\\']).collect();
    for p in &parts {
        if p.is_empty() || *p == "." || *p == ".." {
            return Err(FlowError::invalid(format!(
                "Excel workbook contains an unsafe archive entry path \"{}\".",
                raw
            )));
        }
    }
    Ok(if is_dir { None } else { Some(parts.join("/")) })
}

fn get_rels_path(part: &str) -> String {
    match part.rfind('/') {
        None => format!("_rels/{}.rels", part),
        Some(i) => format!("{}_rels/{}.rels", &part[..=i], &part[i + 1..]),
    }
}

fn combine_part_path(base: &str, rel: &str) -> String {
    match base.rfind('/') {
        None => rel.to_string(),
        Some(i) => format!("{}{}", &base[..=i], rel),
    }
}

fn resolve_rel_target(base: &str, target: &str, target_mode: Option<&str>) -> FlowResult<String> {
    if let Some(m) = target_mode {
        if m.eq_ignore_ascii_case("External") {
            return Err(FlowError::invalid(
                "External relationships are not allowed in Excel workbooks.",
            ));
        }
    }
    if target.trim().is_empty() {
        return Err(FlowError::invalid(
            "Excel workbook contains an empty relationship target.",
        ));
    }
    if target.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7F) {
        return Err(FlowError::invalid(
            "Excel workbook contains a relationship target with invalid characters.",
        ));
    }
    if target.starts_with("\\\\") || target.starts_with("//") || target.starts_with('\\') {
        return Err(FlowError::invalid(
            "Excel workbook contains an external or unsafe relationship target.",
        ));
    }
    if target.contains(':') {
        return Err(FlowError::invalid(
            "External URI schemes and drive paths are not allowed in Excel workbook relationships.",
        ));
    }
    let from_root = target.starts_with('/');
    let body = if from_root { &target[1..] } else { target };
    if body.is_empty() {
        return Err(FlowError::invalid(
            "Excel workbook contains an invalid relationship target.",
        ));
    }
    let parts: Vec<&str> = body.split(['/', '\\']).collect();
    for p in &parts {
        if p.is_empty() || *p == "." || *p == ".." {
            return Err(FlowError::invalid(
                "Path traversal is not allowed in Excel workbook relationships.",
            ));
        }
    }
    let norm = parts.join("/");
    if from_root || base.is_empty() {
        Ok(norm)
    } else {
        Ok(combine_part_path(base, &norm))
    }
}

fn local_name(name: &[u8]) -> &[u8] {
    match name.iter().rposition(|&b| b == b':') {
        Some(i) => &name[i + 1..],
        None => name,
    }
}

fn map_xml_err(e: quick_xml::Error, cancel: &CancelFlag) -> FlowError {
    if cancel.is_canceled() {
        return FlowError::Canceled;
    }
    FlowError::invalid(format!("The Excel workbook XML is malformed: {}", e))
}

fn read_relationships<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    idx: usize,
    base_part: &str,
    total: &mut u64,
    cancel: &CancelFlag,
) -> FlowResult<AHashMap<String, RelInfo>> {
    let file = archive
        .by_index(idx)
        .map_err(|e| FlowError::invalid(e.to_string()))?;
    if file.size() > MAX_ENTRY_BYTES {
        return Err(FlowError::invalid(
            "Excel workbook entry exceeds maximum size.",
        ));
    }
    let bounded = BoundedReader {
        inner: file,
        entry_read: 0,
        total_read: total,
        cancel,
    };
    let mut reader = XmlReader::from_reader(BufReader::with_capacity(16384, bounded));
    let mut buf = Vec::with_capacity(4096);
    let mut rels = AHashMap::new();

    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => {
                return Err(FlowError::invalid("Excel workbook XML prohibits DTDs."));
            }
            Ok(Event::Start(e)) | Ok(Event::Empty(e))
                if local_name(e.name().as_ref()) == b"Relationship" =>
            {
                let mut id = String::new();
                let mut rtype = String::new();
                let mut target = String::new();
                let mut mode: Option<String> = None;
                for attr in e.attributes().flatten() {
                    let val = attr
                        .unescape_value()
                        .map_err(|er| map_xml_err(er, cancel))?;
                    match local_name(attr.key.as_ref()) {
                        b"Id" => id = val.into_owned(),
                        b"Type" => rtype = val.into_owned(),
                        b"Target" => target = val.into_owned(),
                        b"TargetMode" => mode = Some(val.into_owned()),
                        _ => {}
                    }
                }
                let resolved = resolve_rel_target(base_part, &target, mode.as_deref())?;
                if !id.is_empty() {
                    rels.insert(
                        id,
                        RelInfo {
                            rel_type: rtype,
                            target: resolved,
                        },
                    );
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(map_xml_err(e, cancel)),
            _ => {}
        }
    }
    Ok(rels)
}

fn read_workbook_sheets<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    idx: usize,
    total: &mut u64,
    cancel: &CancelFlag,
) -> FlowResult<Vec<SheetRef>> {
    let file = archive
        .by_index(idx)
        .map_err(|e| FlowError::invalid(e.to_string()))?;
    if file.size() > MAX_ENTRY_BYTES {
        return Err(FlowError::invalid(
            "Excel workbook entry exceeds maximum size.",
        ));
    }
    let bounded = BoundedReader {
        inner: file,
        entry_read: 0,
        total_read: total,
        cancel,
    };
    let mut reader = XmlReader::from_reader(BufReader::with_capacity(16384, bounded));
    let mut buf = Vec::with_capacity(4096);
    let mut sheets = Vec::new();
    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => {
                return Err(FlowError::invalid("Excel workbook XML prohibits DTDs."));
            }
            Ok(Event::Start(e)) | Ok(Event::Empty(e))
                if local_name(e.name().as_ref()) == b"sheet" =>
            {
                let mut name = String::new();
                let mut rel_id = String::new();
                for attr in e.attributes().flatten() {
                    let val = attr
                        .unescape_value()
                        .map_err(|er| map_xml_err(er, cancel))?;
                    match local_name(attr.key.as_ref()) {
                        b"name" => name = val.into_owned(),
                        b"id" => rel_id = val.into_owned(),
                        _ => {}
                    }
                }
                if name.is_empty() {
                    return Err(FlowError::invalid(
                        "Excel workbook contains a sheet without a name.",
                    ));
                }
                sheets.push(SheetRef { name, rel_id });
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(map_xml_err(e, cancel)),
            _ => {}
        }
    }
    Ok(sheets)
}

fn eq_sheet_name(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
        || (!(a.is_ascii() && b.is_ascii()) && a.to_lowercase() == b.to_lowercase())
}

fn select_sheet<'a>(sheets: &'a [SheetRef], sheet_name: &str) -> FlowResult<&'a SheetRef> {
    if sheet_name.trim().is_empty() {
        return Ok(&sheets[0]);
    }
    for s in sheets {
        if eq_sheet_name(&s.name, sheet_name) {
            return Ok(s);
        }
    }
    let trimmed = sheet_name.trim();
    for s in sheets {
        if eq_sheet_name(&s.name, trimmed) {
            return Ok(s);
        }
    }
    let avail: Vec<&str> = sheets.iter().map(|s| s.name.as_str()).collect();
    Err(FlowError::invalid(format!(
        "Worksheet \"{}\" was not found. Available sheets: {}.",
        sheet_name,
        avail.join(", ")
    )))
}

fn parse_ooxml_hex4(bytes: &[u8], i: usize) -> Option<u16> {
    if i + 7 > bytes.len() || bytes[i] != b'_' || bytes[i + 1] != b'x' || bytes[i + 6] != b'_' {
        return None;
    }
    let mut val: u16 = 0;
    for &b in &bytes[i + 2..i + 6] {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u16,
            b'a'..=b'f' => (b - b'a' + 10) as u16,
            b'A'..=b'F' => (b - b'A' + 10) as u16,
            _ => return None,
        };
        val = (val << 4) | d;
    }
    Some(val)
}

fn decode_ooxml_escapes(s: &str) -> String {
    if !s.contains("_x") {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(code) = parse_ooxml_hex4(bytes, i) {
            if (0xD800..=0xDBFF).contains(&code) {
                if let Some(low) = parse_ooxml_hex4(bytes, i + 7) {
                    if (0xDC00..=0xDFFF).contains(&low) {
                        let cp = 0x10000
                            + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                            i += 14;
                            continue;
                        }
                    }
                }
            } else if let Some(ch) = char::from_u32(code as u32) {
                out.push(ch);
                i += 7;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn encode_ooxml_escapes(s: &str) -> Cow<'_, str> {
    if !s.contains("_x") {
        return Cow::Borrowed(s);
    }
    let bytes = s.as_bytes();
    let mut out: Option<String> = None;
    let mut last = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if parse_ooxml_hex4(bytes, i).is_some() {
            let buf = out.get_or_insert_with(|| String::with_capacity(s.len() + 16));
            buf.push_str(&s[last..i]);
            buf.push_str("_x005F_");
            i += 1;
            last = i;
            continue;
        }
        i += 1;
    }
    match out {
        Some(mut buf) => {
            buf.push_str(&s[last..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(s),
    }
}

fn read_shared_strings<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    idx: usize,
    total: &mut u64,
    cancel: &CancelFlag,
) -> FlowResult<Vec<String>> {
    let file = archive
        .by_index(idx)
        .map_err(|e| FlowError::invalid(e.to_string()))?;
    if file.size() > MAX_ENTRY_BYTES {
        return Err(FlowError::invalid(
            "Excel workbook entry exceeds maximum size.",
        ));
    }
    let bounded = BoundedReader {
        inner: file,
        entry_read: 0,
        total_read: total,
        cancel,
    };
    let mut reader = XmlReader::from_reader(BufReader::with_capacity(65536, bounded));
    let mut buf = Vec::with_capacity(4096);
    let mut strings = Vec::new();
    let mut in_si = false;
    let mut in_t = false;
    let mut skip_depth = 0usize;
    let mut current = String::new();

    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => {
                return Err(FlowError::invalid("Excel workbook XML prohibits DTDs."));
            }
            Ok(Event::Start(e)) => {
                let qname = e.name();
                let ln = local_name(qname.as_ref());
                if !in_si {
                    if ln == b"si" {
                        if (strings.len() & 1023) == 0 {
                            cancel.check()?;
                        }
                        if strings.len() >= MAX_SHARED_STRINGS {
                            return Err(FlowError::invalid(
                                "Excel workbook contains too many shared strings.",
                            ));
                        }
                        in_si = true;
                        current.clear();
                    }
                } else if skip_depth > 0 {
                    skip_depth += 1;
                } else if ln == b"t" {
                    in_t = true;
                } else if ln != b"r" {
                    skip_depth = 1;
                }
            }
            Ok(Event::Empty(e)) => {
                let qname = e.name();
                let ln = local_name(qname.as_ref());
                if !in_si && ln == b"si" {
                    strings.push(String::new());
                }
            }
            Ok(Event::Text(t)) if in_si && in_t && skip_depth == 0 => {
                let s = t.unescape().map_err(|er| map_xml_err(er, cancel))?;
                if s.contains('\0') {
                    return Err(FlowError::invalid(
                        "Excel workbook contains null characters in shared strings.",
                    ));
                }
                current.push_str(&s);
            }
            Ok(Event::CData(c)) if in_si && in_t && skip_depth == 0 => {
                let s = std::str::from_utf8(c.as_ref())
                    .map_err(|_| FlowError::invalid("Use valid UTF-8 text."))?;
                if s.contains('\0') {
                    return Err(FlowError::invalid(
                        "Excel workbook contains null characters in shared strings.",
                    ));
                }
                current.push_str(s);
            }
            Ok(Event::End(e)) => {
                let qname = e.name();
                let ln = local_name(qname.as_ref());
                if in_si {
                    if skip_depth > 0 {
                        skip_depth -= 1;
                    } else if ln == b"t" {
                        in_t = false;
                    } else if ln == b"si" {
                        in_si = false;
                        let decoded = if current.contains("_x") {
                            let d = decode_ooxml_escapes(&current);
                            current.clear();
                            if d.contains('\0') {
                                return Err(FlowError::invalid(
                                    "Excel workbook contains null characters in shared strings.",
                                ));
                            }
                            d
                        } else {
                            std::mem::take(&mut current)
                        };
                        strings.push(decoded);
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(map_xml_err(e, cancel)),
            _ => {}
        }
    }
    Ok(strings)
}

fn read_worksheet<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    idx: usize,
    shared_strings: Option<&[String]>,
    total: &mut u64,
    cancel: &CancelFlag,
) -> FlowResult<Table> {
    let file = archive
        .by_index(idx)
        .map_err(|e| FlowError::invalid(e.to_string()))?;
    if file.size() > MAX_ENTRY_BYTES {
        return Err(FlowError::invalid(
            "Excel workbook entry exceeds maximum size.",
        ));
    }
    let bounded = BoundedReader {
        inner: file,
        entry_read: 0,
        total_read: total,
        cancel,
    };
    let mut reader = XmlReader::from_reader(BufReader::with_capacity(65536, bounded));
    let mut buf = Vec::with_capacity(4096);

    let mut table: Option<Table> = None;
    let mut row_cells: Vec<String> = Vec::with_capacity(32);
    let mut in_sheet_data = false;
    let mut in_row = false;
    let mut in_cell = false;
    let mut in_v = false;
    let mut in_is = false;
    let mut in_is_t = false;
    let mut cell_skip_depth = 0usize;

    let mut row_number = 0usize;
    let mut next_col = 0usize;
    let mut cur_col = 0usize;
    let mut last_non_empty: isize = -1;
    let mut cell_type = String::new();
    let mut v_text = String::new();
    let mut has_v = false;
    let mut is_text = String::new();
    let mut has_is = false;
    let mut row_ticks = 0usize;

    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => {
                return Err(FlowError::invalid("Excel workbook XML prohibits DTDs."));
            }
            Ok(Event::Start(e)) => {
                let qname = e.name();
                let ln = local_name(qname.as_ref());
                if !in_sheet_data {
                    if ln == b"sheetData" {
                        in_sheet_data = true;
                    }
                } else if !in_row {
                    if ln == b"row" {
                        if (row_ticks & 255) == 0 {
                            cancel.check()?;
                        }
                        row_ticks += 1;
                        in_row = true;
                        row_cells.clear();
                        next_col = 0;
                        last_non_empty = -1;
                        let mut parsed_r = None;
                        for attr in e.attributes().flatten() {
                            if local_name(attr.key.as_ref()) == b"r" {
                                if let Ok(s) = std::str::from_utf8(attr.value.as_ref()) {
                                    if let Ok(n) = s.parse::<usize>() {
                                        if n > 0 {
                                            parsed_r = Some(n);
                                        }
                                    }
                                }
                            }
                        }
                        row_number = parsed_r.unwrap_or(row_number + 1);
                    }
                } else if !in_cell {
                    if ln == b"c" {
                        in_cell = true;
                        in_v = false;
                        in_is = false;
                        in_is_t = false;
                        cell_skip_depth = 0;
                        cell_type.clear();
                        v_text.clear();
                        has_v = false;
                        is_text.clear();
                        has_is = false;
                        let mut ref_col = None;
                        for attr in e.attributes().flatten() {
                            match local_name(attr.key.as_ref()) {
                                b"r" => {
                                    let s = std::str::from_utf8(attr.value.as_ref())
                                        .map_err(|_| FlowError::invalid("Invalid cell ref."))?;
                                    ref_col = Some(parse_cell_col(s)?);
                                }
                                b"t" => {
                                    let s = std::str::from_utf8(attr.value.as_ref())
                                        .map_err(|_| FlowError::invalid("Invalid cell type."))?;
                                    cell_type.push_str(s);
                                }
                                _ => {}
                            }
                        }
                        if let Some(c) = ref_col {
                            cur_col = c;
                            next_col = c + 1;
                        } else {
                            cur_col = next_col;
                            next_col += 1;
                        }
                    }
                } else if cell_skip_depth > 0 {
                    cell_skip_depth += 1;
                } else if in_is {
                    if ln == b"t" {
                        in_is_t = true;
                    } else if ln != b"r" {
                        cell_skip_depth = 1;
                    }
                } else if ln == b"v" {
                    in_v = true;
                    has_v = true;
                } else if ln == b"is" {
                    in_is = true;
                    has_is = true;
                } else {
                    cell_skip_depth = 1;
                }
            }
            Ok(Event::Empty(e)) => {
                let qname = e.name();
                let ln = local_name(qname.as_ref());
                if in_row && !in_cell && ln == b"c" {
                    let mut ref_col = None;
                    for attr in e.attributes().flatten() {
                        if local_name(attr.key.as_ref()) == b"r" {
                            let s = std::str::from_utf8(attr.value.as_ref())
                                .map_err(|_| FlowError::invalid("Invalid cell ref."))?;
                            ref_col = Some(parse_cell_col(s)?);
                        }
                    }
                    next_col = ref_col.map(|c| c + 1).unwrap_or(next_col + 1);
                }
            }
            Ok(Event::Text(t)) if in_cell && cell_skip_depth == 0 => {
                if in_v {
                    let s = t.unescape().map_err(|er| map_xml_err(er, cancel))?;
                    v_text.push_str(&s);
                } else if in_is && in_is_t {
                    let s = t.unescape().map_err(|er| map_xml_err(er, cancel))?;
                    is_text.push_str(&s);
                }
            }
            Ok(Event::CData(c)) if in_cell && cell_skip_depth == 0 => {
                let s = std::str::from_utf8(c.as_ref())
                    .map_err(|_| FlowError::invalid("Use valid UTF-8 text."))?;
                if in_v {
                    v_text.push_str(s);
                } else if in_is && in_is_t {
                    is_text.push_str(s);
                }
            }
            Ok(Event::End(e)) => {
                let qname = e.name();
                let ln = local_name(qname.as_ref());
                if in_cell {
                    if cell_skip_depth > 0 {
                        cell_skip_depth -= 1;
                    } else if in_is && ln == b"t" {
                        in_is_t = false;
                    } else if ln == b"is" {
                        in_is = false;
                    } else if ln == b"v" {
                        in_v = false;
                    } else if ln == b"c" {
                        in_cell = false;
                        if has_is && is_text.contains("_x") {
                            is_text = decode_ooxml_escapes(&is_text);
                        } else if (cell_type == "str" || cell_type == "inlineStr")
                            && has_v
                            && v_text.contains("_x")
                        {
                            v_text = decode_ooxml_escapes(&v_text);
                        }
                        let val: &str = resolve_cell_value(
                            &cell_type,
                            has_v,
                            &v_text,
                            has_is,
                            &is_text,
                            shared_strings,
                        )?;
                        if val.contains('\0') {
                            return Err(FlowError::invalid(
                                "Excel cells cannot contain null characters.",
                            ));
                        }
                        if val.len() > MAX_CELL && val.encode_utf16().count() > MAX_CELL {
                            return Err(FlowError::invalid(format!(
                                "One field exceeds {} characters.",
                                MAX_CELL
                            )));
                        }
                        if !val.is_empty() {
                            if let Some(ref t) = table {
                                if cur_col >= t.col_count() {
                                    return Err(FlowError::invalid(format!(
                                        "Row {} has a value in column {} beyond the {} header columns.",
                                        row_number,
                                        column_name(cur_col),
                                        t.col_count()
                                    )));
                                }
                            } else if cur_col >= MAX_COLUMNS {
                                return Err(FlowError::invalid(
                                    "A table must have 1–128 columns.",
                                ));
                            }
                            while row_cells.len() <= cur_col {
                                row_cells.push(String::new());
                            }
                            row_cells[cur_col].clear();
                            row_cells[cur_col].push_str(val);
                            if (cur_col as isize) > last_non_empty {
                                last_non_empty = cur_col as isize;
                            }
                        }
                    }
                } else if in_row && ln == b"row" {
                    in_row = false;
                    if last_non_empty < 0 {
                        continue;
                    }
                    if let Some(ref mut t) = table {
                        let cols = t.col_count();
                        let mut guard = t.start_row()?;
                        for c in 0..cols {
                            let s = row_cells.get(c).map(String::as_str).unwrap_or("");
                            t.push_stream_cell(&mut guard, s)?;
                        }
                        t.finish_row(guard)?;
                    } else {
                        let width = (last_non_empty as usize) + 1;
                        let headers: Vec<&str> = (0..width)
                            .map(|c| row_cells.get(c).map(String::as_str).unwrap_or(""))
                            .collect();
                        table = Some(Table::with_capacity(&headers, 4096, 65536)?);
                    }
                } else if in_sheet_data && ln == b"sheetData" {
                    in_sheet_data = false;
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(map_xml_err(e, cancel)),
            _ => {}
        }
    }

    table.ok_or_else(|| FlowError::invalid("Worksheet contains no header row."))
}

fn resolve_cell_value<'a>(
    cell_type: &str,
    has_v: bool,
    v_text: &'a str,
    has_is: bool,
    is_text: &'a str,
    shared: Option<&'a [String]>,
) -> FlowResult<&'a str> {
    match cell_type {
        "" | "n" | "str" | "e" | "d" => Ok(if has_v { v_text } else { "" }),
        "inlineStr" => Ok(if has_is {
            is_text
        } else if has_v {
            v_text
        } else {
            ""
        }),
        "s" => {
            if !has_v || v_text.is_empty() {
                return Ok("");
            }
            let idx = v_text.parse::<usize>().map_err(|_| {
                FlowError::invalid(format!(
                    "Invalid shared string reference \"{}\" in worksheet.",
                    v_text
                ))
            })?;
            let list = shared.ok_or_else(|| {
                FlowError::invalid(format!(
                    "Invalid shared string reference \"{}\" in worksheet.",
                    v_text
                ))
            })?;
            list.get(idx).map(String::as_str).ok_or_else(|| {
                FlowError::invalid(format!(
                    "Invalid shared string reference \"{}\" in worksheet.",
                    v_text
                ))
            })
        }
        "b" => {
            if !has_v || v_text.is_empty() {
                return Ok("");
            }
            if v_text == "1" || v_text.eq_ignore_ascii_case("true") {
                Ok("true")
            } else if v_text == "0" || v_text.eq_ignore_ascii_case("false") {
                Ok("false")
            } else {
                Err(FlowError::invalid(format!(
                    "Invalid boolean cell value \"{}\" in worksheet.",
                    v_text
                )))
            }
        }
        _ => Ok(if has_is {
            is_text
        } else if has_v {
            v_text
        } else {
            ""
        }),
    }
}

fn parse_cell_col(cell_ref: &str) -> FlowResult<usize> {
    let bytes = cell_ref.as_bytes();
    if bytes.is_empty() {
        return Err(FlowError::invalid("Empty cell reference in worksheet."));
    }
    let mut i = 0usize;
    let mut col: u64 = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_uppercase() {
            col = col * 26 + (b - b'A' + 1) as u64;
        } else if b.is_ascii_lowercase() {
            col = col * 26 + (b - b'a' + 1) as u64;
        } else {
            break;
        }
        if col > 16384 {
            return Err(FlowError::invalid(format!(
                "Invalid cell reference \"{}\" in worksheet.",
                cell_ref
            )));
        }
        i += 1;
    }
    if i == 0 || i == bytes.len() || !bytes[i..].iter().all(|b| b.is_ascii_digit()) {
        return Err(FlowError::invalid(format!(
            "Invalid cell reference \"{}\" in worksheet.",
            cell_ref
        )));
    }
    Ok((col - 1) as usize)
}

fn column_name(index: usize) -> String {
    let mut buf = [0u8; 4];
    let mut pos = 4;
    let mut n = index + 1;
    while n > 0 {
        pos -= 1;
        buf[pos] = b'A' + ((n - 1) % 26) as u8;
        n = (n - 1) / 26;
    }
    std::str::from_utf8(&buf[pos..]).unwrap().to_string()
}

fn validate_xml_text(s: &str) -> FlowResult<()> {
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
                "Excel cells cannot contain null or invalid XML control characters.",
            ));
        }
    }
    Ok(())
}

pub fn write_xlsx<W: Write + Seek>(
    stream: &mut W,
    data: &Table,
    cancel: &CancelFlag,
) -> FlowResult<()> {
    cancel.check()?;
    for h in data.headers() {
        validate_xml_text(h)?;
    }
    let cols = data.col_count();
    for r in 0..data.row_count() {
        if (r & 255) == 0 {
            cancel.check()?;
        }
        for c in 0..cols {
            validate_xml_text(data.cell(r, c))?;
        }
    }

    let col_names: Vec<String> = (0..cols).map(column_name).collect();
    let mut zip = ZipWriter::new(stream);
    let opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .compression_level(Some(1));

    zip.start_file("[Content_Types].xml", opts)
        .map_err(|e| FlowError::io(e.to_string()))?;
    write!(
        zip,
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><Types xmlns=\"{}\">\
         <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
         <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
         <Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
         <Override PartName=\"/xl/worksheets/sheet1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>\
         </Types>",
        NS_CONTENT_TYPES
    )?;

    zip.start_file("_rels/.rels", opts)
        .map_err(|e| FlowError::io(e.to_string()))?;
    write!(
        zip,
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><Relationships xmlns=\"{}\">\
         <Relationship Id=\"rId1\" Type=\"{}\" Target=\"xl/workbook.xml\"/>\
         </Relationships>",
        NS_PKG_REL, TYPE_OFFICE_DOC
    )?;

    zip.start_file("xl/workbook.xml", opts)
        .map_err(|e| FlowError::io(e.to_string()))?;
    write!(
        zip,
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><workbook xmlns=\"{}\" xmlns:r=\"{}\">\
         <sheets><sheet name=\"Data\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>",
        NS_MAIN, NS_REL
    )?;

    zip.start_file("xl/_rels/workbook.xml.rels", opts)
        .map_err(|e| FlowError::io(e.to_string()))?;
    write!(
        zip,
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><Relationships xmlns=\"{}\">\
         <Relationship Id=\"rId1\" Type=\"{}\" Target=\"worksheets/sheet1.xml\"/>\
         </Relationships>",
        NS_PKG_REL, TYPE_WORKSHEET
    )?;

    zip.start_file("xl/worksheets/sheet1.xml", opts)
        .map_err(|e| FlowError::io(e.to_string()))?;
    {
        let mut w = BufWriter::with_capacity(65536, &mut zip);
        write!(
            w,
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><worksheet xmlns=\"{}\"><dimension ref=\"A1:{}{}\"/><sheetData>",
            NS_MAIN,
            col_names[cols - 1],
            data.row_count() + 1
        )?;
        write_sheet_row(&mut w, 1, &col_names, |c| data.headers()[c].as_str())?;
        for r in 0..data.row_count() {
            if (r & 255) == 0 {
                cancel.check()?;
            }
            write_sheet_row(&mut w, r + 2, &col_names, |c| data.cell(r, c))?;
        }
        w.write_all(b"</sheetData></worksheet>")?;
        w.flush()?;
    }

    zip.finish().map_err(|e| FlowError::io(e.to_string()))?;
    Ok(())
}

fn write_sheet_row<'a, W: Write, F: Fn(usize) -> &'a str>(
    w: &mut W,
    row_no: usize,
    col_names: &[String],
    get_cell: F,
) -> std::io::Result<()> {
    let mut row_buf = [0u8; 20];
    let row_str = format_usize(row_no, &mut row_buf);
    w.write_all(b"<row r=\"")?;
    w.write_all(row_str)?;
    w.write_all(b"\">")?;
    for (c, col_name) in col_names.iter().enumerate() {
        w.write_all(b"<c r=\"")?;
        w.write_all(col_name.as_bytes())?;
        w.write_all(row_str)?;
        w.write_all(b"\" t=\"inlineStr\"><is><t xml:space=\"preserve\">")?;
        let encoded = encode_ooxml_escapes(get_cell(c));
        write_xml_escaped(w, encoded.as_ref())?;
        w.write_all(b"</t></is></c>")?;
    }
    w.write_all(b"</row>")
}

#[inline]
fn format_usize(mut n: usize, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = 20;
    if n == 0 {
        i -= 1;
        buf[i] = b'0';
        return &buf[i..];
    }
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    &buf[i..]
}

#[inline]
fn write_xml_escaped<W: Write>(w: &mut W, s: &str) -> std::io::Result<()> {
    let bytes = s.as_bytes();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if !matches!(b, b'&' | b'<' | b'>' | b'\r' | b'\n') {
            continue;
        }
        if i > start {
            w.write_all(&bytes[start..i])?;
        }
        match b {
            b'&' => w.write_all(b"&amp;")?,
            b'<' => w.write_all(b"&lt;")?,
            b'>' => w.write_all(b"&gt;")?,
            b'\r' => w.write_all(b"&#xD;")?,
            b'\n' => w.write_all(b"&#xA;")?,
            _ => {}
        }
        start = i + 1;
    }
    if start < bytes.len() {
        w.write_all(&bytes[start..])?;
    }
    Ok(())
}
