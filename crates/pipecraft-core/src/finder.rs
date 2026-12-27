use crate::project::{ComponentDef, COMPONENTS};
use ahash::{AHashMap, AHashSet};
use std::sync::OnceLock;

const REFERENCE_TSV: &str = include_str!("../assets/Reference.tsv");

const ALIASES: &[(&str, &str)] = &[
    ("read", "tFileInputDelimited"),
    ("write", "tFileOutputDelimited"),
    ("readExcel", "tFileInputExcel"),
    ("writeExcel", "tFileOutputExcel"),
    ("readJson", "tFileInputJSON"),
    ("writeJson", "tFileOutputJSON"),
    ("readXml", "tFileInputXML"),
    ("writeXml", "tFileOutputXML"),
    ("dbConnection", "tPostgresqlConnection"),
    ("dbInput", "tPostgresqlInput"),
    ("dbOutput", "tPostgresqlOutput"),
    ("dbRow", "tPostgresqlRow"),
    ("paste", "tFixedFlowInput"),
    ("generate", "tRowGenerator"),
    ("map", "tMap"),
    ("filter", "tFilterRow"),
    ("select", "tFilterColumns"),
    ("unique", "tUniqRow"),
    ("group", "tAggregateRow"),
    ("sort", "tSortRow"),
    ("joinRows", "tJoin"),
    ("unionRows", "tUnite"),
    ("duplicate", "tReplicate"),
    ("log", "tLogRow"),
    ("replace", "tReplace"),
    ("normalize", "tNormalize"),
    ("denormalize", "tDenormalize"),
    ("sampleRows", "tSampleRow"),
    ("pivot", "tPivotToColumnsDelimited"),
    ("parseFields", "tExtractDelimitedFields"),
    ("validate", "tSchemaComplianceCheck"),
];

const FREQUENT: &[&str] = &[
    "tMap",
    "tFileInputDelimited",
    "tLogRow",
    "tFilterRow",
    "tFileOutputDelimited",
    "tAggregateRow",
    "tJoin",
    "tSortRow",
];

const FILLER: &[&str] = &["a", "an", "the", "and", "to", "with", "from", "into"];

#[derive(Clone, Debug)]
pub struct FinderEntry {
    pub local: Option<&'static ComponentDef>,
    pub name: String,
    pub reference: String,
    pub families: Vec<String>,
    pub rank: usize,
    title: String,
    alias: String,
    hints: Vec<String>,
}

pub struct FinderCatalog {
    pub entries: Vec<FinderEntry>,
    pub families: Vec<String>,
    pub name_count: usize,
    pub family_count: usize,
}

static CATALOG: OnceLock<FinderCatalog> = OnceLock::new();

pub fn catalog() -> &'static FinderCatalog {
    CATALOG.get_or_init(build_catalog)
}

fn extra_keywords(name: &str) -> &'static str {
    match name {
        "tFileInputDelimited" => "csv tsv flat file read import load",
        "tFileOutputDelimited" => "csv tsv flat file write export save",
        "tMap" => "map columns mapping transform transformation transformations flow fields",
        "tLogRow" => "print inspect console debug",
        "tFilterRow" => "condition rows where",
        "tFilterColumns" => "select keep drop fields",
        "tAggregateRow" => "group by count sum total average mean",
        "tUniqRow" => "remove duplicates deduplicate distinct unique",
        "tSortRow" => "sort rows order by ascending descending",
        "tUnite" => "union combine append concatenate flows",
        "tJoin" => "join lookup merge inner left",
        "tReplicate" => "duplicate branch flow copy",
        "tFileInputExcel" => "read import spreadsheet xlsx xls",
        "tFileOutputExcel" => "write export spreadsheet xlsx xls",
        "tFileInputJSON" => "read import json jsonl ndjson file",
        "tFileOutputJSON" => "write export json jsonl ndjson save",
        "tFileInputXML" => "read import xml file",
        "tFileOutputXML" => "write export xml save",
        "tPostgresqlConnection" => "db database connection sql postgres postgresql mysql mssql sqlserver odbc sqlite",
        "tPostgresqlInput" => "db database input query select sql postgres postgresql mysql mssql sqlserver odbc sqlite",
        "tPostgresqlOutput" => "db database output write insert table sql postgres postgresql mysql mssql sqlserver odbc sqlite",
        "tPostgresqlRow" => "db database row execute statement sql postgres postgresql mysql mssql sqlserver odbc sqlite",
        _ if name.ends_with("Input") || name.starts_with("tFileInput") => "read import load query",
        _ if name.ends_with("Output") || name.starts_with("tFileOutput") => "write export save insert",
        _ => "",
    }
}

fn build_catalog() -> FinderCatalog {
    let mut by_alias: AHashMap<&str, &'static ComponentDef> = AHashMap::new();
    for &(id, alias) in ALIASES {
        if let Some(comp) = COMPONENTS.iter().find(|c| c.id == id) {
            by_alias.insert(alias, comp);
        }
    }

    let mut entries = Vec::with_capacity(600);
    let mut added_local = AHashSet::new();
    let mut ref_families = AHashSet::new();
    let mut all_families = AHashSet::new();

    for line in REFERENCE_TSV.lines() {
        let mut parts = line.split('\t');
        let Some(ref_name) = parts.next() else { continue };
        let fams_str = parts.next().unwrap_or("");
        let fams: Vec<String> = fams_str
            .split('|')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        for f in &fams {
            ref_families.insert(f.clone());
        }
        let local = by_alias.get(ref_name).copied();
        if let Some(c) = local {
            added_local.insert(c.id);
        }
        entries.push(make_entry(local, ref_name, fams, &mut all_families));
    }

    let name_count = entries.len();
    let family_count = ref_families.len();

    for c in COMPONENTS {
        if !added_local.contains(c.id) {
            let alias = ALIASES
                .iter()
                .find(|(id, _)| *id == c.id)
                .map(|(_, a)| *a)
                .unwrap_or("");
            entries.push(make_entry(Some(c), alias, Vec::new(), &mut all_families));
        }
    }

    let mut families: Vec<String> = all_families.into_iter().collect();
    families.sort_by(|a, b| a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()));

    FinderCatalog {
        entries,
        families,
        name_count,
        family_count,
    }
}

fn make_entry(
    local: Option<&'static ComponentDef>,
    reference: &str,
    ref_fams: Vec<String>,
    all_families: &mut AHashSet<String>,
) -> FinderEntry {
    let rank = FREQUENT
        .iter()
        .position(|&x| x == reference)
        .unwrap_or(FREQUENT.len());
    let name = local.map(|c| c.name.to_string()).unwrap_or_else(|| reference.to_string());
    let mut families = Vec::new();
    if let Some(c) = local {
        families.push(c.family.to_string());
    }
    for f in ref_fams {
        if !families.contains(&f) {
            families.push(f);
        }
    }
    for f in &families {
        all_families.insert(f.clone());
    }
    let title = name.to_lowercase().replace(' ', "");
    let alias = reference.to_lowercase();
    let mut hints_raw = families.join(" ");
    hints_raw.push(' ');
    hints_raw.push_str(extra_keywords(reference));
    if let Some(c) = local {
        hints_raw.push(' ');
        hints_raw.push_str(c.id);
        hints_raw.push(' ');
        hints_raw.push_str(c.tags);
    }
    let hints: Vec<String> = hints_raw
        .to_lowercase()
        .split_whitespace()
        .map(String::from)
        .collect();

    FinderEntry {
        local,
        name,
        reference: reference.to_string(),
        families,
        rank,
        title,
        alias,
        hints,
    }
}

impl FinderCatalog {
    pub fn search(
        &self,
        text: &str,
        family: Option<&str>,
        only_local: bool,
    ) -> Vec<&FinderEntry> {
        let lower = text.to_lowercase();
        let words: Vec<&str> = lower
            .split(|c: char| !c.is_alphanumeric())
            .filter(|s| !s.is_empty())
            .collect();
        let filtered: Vec<&str> = words
            .iter()
            .copied()
            .filter(|w| !FILLER.contains(w))
            .collect();
        let terms = if filtered.is_empty() { words } else { filtered };
        let key: String = terms.concat();

        let mut scored: Vec<(i32, &FinderEntry)> = Vec::new();
        for e in &self.entries {
            if only_local && e.local.is_none() {
                continue;
            }
            if let Some(fam) = family {
                if !e.families.iter().any(|f| f == fam) {
                    continue;
                }
            }
            let sc = score_entry(e, &key, &terms);
            if sc >= 0 {
                scored.push((sc, e));
            }
        }
        scored.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.local.is_none().cmp(&b.1.local.is_none()))
                .then_with(|| a.1.rank.cmp(&b.1.rank))
                .then_with(|| {
                    a.1.name
                        .to_ascii_lowercase()
                        .cmp(&b.1.name.to_ascii_lowercase())
                })
        });
        scored.into_iter().map(|(_, e)| e).collect()
    }
}

fn score_entry(e: &FinderEntry, key: &str, terms: &[&str]) -> i32 {
    if key.is_empty() {
        return 0;
    }
    if e.title == key || e.alias == key || e.alias == format!("t{}", key) {
        return i32::MAX;
    }
    let mut score = 0;
    for &w in terms {
        if e.alias == format!("tfileinput{}", w)
            || e.alias == format!("tfileoutput{}", w)
            || ((w == "csv" || w == "tsv")
                && e.local.map(|c| c.id == "read" || c.id == "write").unwrap_or(false))
        {
            score += 10;
        } else if e.title.starts_with(w)
            || e.alias.starts_with(w)
            || e.alias.starts_with(&format!("t{}", w))
        {
            score += 8;
        } else if e.title.contains(w) || e.alias.contains(w) {
            score += 5;
        } else if e.hints.iter().any(|h| h.starts_with(w)) {
            score += 3;
        } else if e
            .local
            .map(|c| c.help.to_lowercase().contains(w))
            .unwrap_or(false)
        {
            score += 1;
        } else {
            return -1;
        }
    }
    score
}
