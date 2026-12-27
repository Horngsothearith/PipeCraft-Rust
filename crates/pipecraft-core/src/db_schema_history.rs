use crate::database::DbProfile;
use crate::db_schema::{DbColumnSpec, DbSchemaColumn, DbSchemaReport, TargetColumns};
use crate::error::{FlowError, FlowResult};
use crate::project::Step;
use crate::table::MAX_COLUMNS;
use crate::workspace::{atomic_write, read_limited, require_local, Workspace};
use ahash::{AHashMap, AHashSet};
use std::io::Write;
use std::path::PathBuf;

const MAX_HISTORY_BYTES: usize = 512 * 1024;

/// One local baseline per output and destination. It is never a source of SQL.
/// Only the live target determines which columns can be widened.
pub struct DbSchemaHistory {
    path: PathBuf,
    case_sensitive: bool,
    /// Map normalized column name -> (original name, declared type display).
    previous: AHashMap<String, (String, String)>,
}

impl DbSchemaHistory {
    fn key_for(case_sensitive: bool, name: &str) -> String {
        if case_sensitive {
            name.to_string()
        } else {
            name.to_lowercase()
        }
    }

    fn key(&self, name: &str) -> String {
        Self::key_for(self.case_sensitive, name)
    }

    pub fn load(workspace: &Workspace, profile: &DbProfile, output: &Step) -> FlowResult<Self> {
        let case_sensitive = profile.provider == "PostgreSQL";
        let table_name = output.values.get(1).map(|s| s.trim()).unwrap_or("");
        let identity = [
            output.key.as_str(),
            profile.name.as_str(),
            profile.provider.as_str(),
            profile.host.as_str(),
            profile.port.as_str(),
            profile.database.as_str(),
            profile.driver.as_str(),
            table_name,
        ]
        .join("\0");
        let name = sha256_hex_upper(identity.as_bytes());
        let path = workspace
            .connections_dir()
            .join("Schema")
            .join(format!("{}.json", name));
        require_local(&path)?;

        let mut previous = AHashMap::new();
        if !path.exists() {
            return Ok(Self {
                path,
                case_sensitive,
                previous,
            });
        }

        let parse_res: Result<(), ()> = (|| {
            let raw_bytes = read_limited(&path, MAX_HISTORY_BYTES).map_err(|_| ())?;
            let bytes = raw_bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw_bytes);
            let pairs: Vec<Vec<String>> = serde_json::from_slice(bytes).map_err(|_| ())?;
            if pairs.len() > MAX_COLUMNS {
                return Err(());
            }
            for pair in pairs {
                if pair.len() != 2
                    || pair[0].is_empty()
                    || pair[0].chars().count() > 128
                    || pair[1].is_empty()
                    || pair[1].chars().count() > 512
                    || pair[0].chars().any(|c| c.is_control())
                    || pair[1].chars().any(|c| c.is_control())
                {
                    return Err(());
                }
                let key = Self::key_for(case_sensitive, &pair[0]);
                if previous.contains_key(&key) {
                    return Err(());
                }
                previous.insert(key, (pair[0].clone(), pair[1].clone()));
            }
            Ok(())
        })();

        if parse_res.is_err() {
            return Err(FlowError::invalid(format!(
                "Cannot read the last successful schema. Check Connections\\Schema\\{}.json.",
                name
            )));
        }

        Ok(Self {
            path,
            case_sensitive,
            previous,
        })
    }

    pub fn compare(
        &self,
        report: &mut DbSchemaReport,
        target: Option<&TargetColumns>,
        policy: &str,
    ) {
        if self.previous.is_empty() {
            return;
        }
        let mut remaining: AHashSet<String> = self.previous.keys().cloned().collect();
        for c in &mut report.columns {
            let k = self.key(&c.name);
            remaining.remove(&k);
            if let Some((_, old)) = self.previous.get(&k) {
                c.previous = Some(old.clone());
            } else if c.source != "Undeclared" {
                c.previous = Some("Missing".to_string());
            }
            let Some(ref prev) = c.previous else { continue };
            if prev == &c.source || c.problem.is_some() {
                continue;
            }
            if policy == "Show error" {
                c.problem = Some("Source changed".to_string());
            } else if c.alter.is_none() && !report.create {
                c.action = "Accept change".to_string();
            }
        }

        let mut removed: Vec<&(String, String)> = remaining
            .iter()
            .filter_map(|k| self.previous.get(k))
            .collect();
        removed.sort_by(|a, b| {
            a.0.to_lowercase()
                .cmp(&b.0.to_lowercase())
                .then_with(|| a.0.cmp(&b.0))
        });
        for (orig_name, old_type) in removed {
            let target_disp = target
                .and_then(|t| t.get(orig_name))
                .map(|s| s.display())
                .unwrap_or_else(|| "Missing".to_string());
            report.columns.push(DbSchemaColumn {
                name: orig_name.clone(),
                previous: Some(old_type.clone()),
                source: "Missing".to_string(),
                target: target_disp,
                problem: if policy == "Show error" {
                    Some("Source removed".to_string())
                } else {
                    None
                },
                action: "Omit from insert".to_string(),
                alter: None,
                null_clause: String::new(),
                native_scalar: false,
            });
        }
    }

    pub fn save(
        &self,
        headers: &[String],
        columns: &[Option<DbColumnSpec>],
        report: &mut DbSchemaReport,
    ) {
        let pairs: Vec<[String; 2]> = headers
            .iter()
            .enumerate()
            .filter_map(|(i, h)| {
                columns
                    .get(i)
                    .and_then(|c| c.as_ref())
                    .map(|spec| [h.clone(), spec.display()])
            })
            .collect();
        if pairs.len() == self.previous.len()
            && pairs.iter().all(|pair| {
                self.previous
                    .get(&self.key(&pair[0]))
                    .map(|(_, v)| v == &pair[1])
                    .unwrap_or(false)
            })
        {
            return;
        }
        // A local I/O error after a committed insert must never invite a duplicate retry.
        let res: FlowResult<()> = (|| {
            require_local(&self.path)?;
            if let Some(parent) = self.path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let bytes =
                serde_json::to_vec(&pairs).map_err(|e| FlowError::invalid(e.to_string()))?;
            atomic_write(&self.path, true, |f| {
                f.write_all(&bytes).map_err(Into::into)
            })
        })();
        if let Err(err) = res {
            report.warning = Some(format!(
                "Database write committed. Could not save the source schema. {}",
                err
            ));
        }
    }
}

/// Pure-Rust FIPS 180-4 SHA-256 returning 64 uppercase hex chars (identical to .NET SHA256).
pub fn sha256_hex_upper(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(out, "{:08X}", word);
    }
    out
}
