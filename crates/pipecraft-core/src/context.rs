use crate::error::{FlowError, FlowResult};
use crate::project::Project;
use ahash::AHashMap;

pub fn parse_context(text: Option<&str>) -> FlowResult<AHashMap<String, String>> {
    let mut map = AHashMap::new();
    let Some(raw) = text else { return Ok(map) };
    let raw = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    if (raw.len() > 1_000_000 && raw.chars().count() > 1_000_000) || raw.contains('\0') {
        return Err(FlowError::invalid(
            "Check the project context. Use up to one million characters without nulls.",
        ));
    }
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(eq) = line.find('=') else {
            return Err(FlowError::invalid(format!(
                "Context line {} · Use name=value.",
                idx + 1
            )));
        };
        let name = line[..eq].trim();
        let value = line[eq + 1..].trim();
        if name.is_empty()
            || name.len() > 64
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(FlowError::invalid(format!(
                "Context line {} · Use letters, digits and _ for the name.",
                idx + 1
            )));
        }
        if (value.len() > 512 && value.chars().count() > 512)
            || value.chars().any(|c| c.is_control())
        {
            return Err(FlowError::invalid(format!(
                "Context line {} · Use a single-line value of up to 512 characters.",
                idx + 1
            )));
        }
        map.insert(name.to_string(), value.to_string());
    }
    Ok(map)
}

pub fn resolve_project(project: &mut Project) -> Result<(), (String, isize)> {
    let vars = match parse_context(project.context.as_deref()) {
        Ok(v) => v,
        Err(e) => return Err((e.to_string(), -1)),
    };
    if vars.is_empty() {
        // Still check for unresolved ${...} placeholders in single-line text fields.
    }
    for (i, step) in project.steps.iter_mut().enumerate() {
        let def = match crate::project::component_by_id(&step.id) {
            Some(d) => d,
            None => return Err(("Unknown component.".into(), i as isize)),
        };
        for (j, val) in step.values.iter_mut().enumerate() {
            if j >= def.fields.len() {
                break;
            }
            if def.fields[j].kind != "text" {
                continue;
            }
            if !val.contains("${") {
                continue;
            }
            match substitute(val, &vars) {
                Ok(resolved) => {
                    if resolved.len() > 512 && resolved.chars().count() > 512 {
                        return Err((
                            "Expanded context value exceeds 512 characters.".into(),
                            i as isize,
                        ));
                    }
                    *val = resolved;
                }
                Err(e) => return Err((e.to_string(), i as isize)),
            }
        }
    }
    Ok(())
}

fn substitute(input: &str, vars: &AHashMap<String, String>) -> FlowResult<String> {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(rel_end) = input[i + 2..].find('}') {
                let name = &input[i + 2..i + 2 + rel_end];
                if let Some(val) = vars.get(name) {
                    out.push_str(val);
                    i = i + 2 + rel_end + 1;
                    continue;
                } else {
                    return Err(FlowError::invalid(format!(
                        "Context variable “{}” is not defined.",
                        name
                    )));
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}
