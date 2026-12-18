//! Free-form query templates, separate from the Generator's predicate grammar.
use crate::{Target, generator::quote};
use serde::{Deserialize, Serialize};

pub const MAX_TEMPLATES: usize = 64;
pub const MAX_FIELDS: usize = 32;
const MAX_PREVIEW: usize = 128 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueryTemplate {
    pub name: String,
    pub body: String,
    pub fields: Vec<String>,
}

// Legacy configs omit the templates key. Read only the built-in template
// section, so an explicitly empty library stays empty and rules stay untouched.
pub fn examples() -> Vec<QueryTemplate> {
    #[derive(Deserialize)]
    struct Defaults {
        templates: Vec<QueryTemplate>,
    }
    toml::from_str::<Defaults>(crate::config::PRESETS)
        .expect("embedded template library")
        .templates
}

pub struct Preview {
    pub text: String,
    pub missing: Vec<String>,
}

pub struct TimeValues<'a> {
    pub today: &'a str,
    pub yesterday: &'a str,
    pub now: &'a str,
}

struct Slot<'a> {
    token: &'a str,
    name: &'a str,
    quote: Option<Target>,
}

fn automatic(name: &str) -> bool {
    matches!(name, "today" | "yesterday" | "now")
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.chars().all(|c| c.is_alphanumeric() || c == '_')
}

impl QueryTemplate {
    // Walk the original source only. Substituted strings are never reinterpreted.
    fn walk<'a>(
        &'a self,
        mut visit: impl FnMut(&'a str, Option<Slot<'a>>) -> Result<(), String>,
    ) -> Result<(), String> {
        if self.body.len() > 32768 {
            return Err("Template exceeds 32 KiB.".into());
        }
        if self.body.trim().is_empty() {
            return Err("Enter a query template.".into());
        }
        let mut rest = self.body.as_str();
        loop {
            let (literal, next) = rest.split_at(rest.find("{{").unwrap_or(rest.len()));
            if literal.contains("}}") {
                return Err("Unexpected }} in template.".into());
            }
            if next.is_empty() {
                return visit(literal, None);
            }
            let (inner, tail) = next[2..]
                .split_once("}}")
                .ok_or("Missing }} after variable.")?;
            let (name, quote) = match inner.split_once(':') {
                None => (inner, None),
                Some((s, "mp")) => (s, Some(Target::MaxPatrol)),
                Some((s, "kuma")) => (s, Some(Target::Kuma)),
                _ => return Err("Use {{name}}, {{name:mp}} or {{name:kuma}}.".into()),
            };
            if !valid_name(name) {
                return Err(
                    "Variable names need 1–64 bytes: letters, digits or underscores.".into(),
                );
            }
            visit(
                literal,
                Some(Slot {
                    token: &next[..inner.len() + 4],
                    name,
                    quote,
                }),
            )?;
            rest = tail;
        }
    }

    pub fn detect_fields(&self) -> Result<Vec<String>, String> {
        let mut fields = Vec::new();
        self.walk(|_, slot| {
            if let Some(s) = slot
                && !automatic(s.name)
                && !fields.iter().any(|name| name == s.name)
            {
                if fields.len() == MAX_FIELDS {
                    return Err("Use at most 32 fields.".into());
                }
                fields.push(s.name.to_owned());
            }
            Ok(())
        })?;
        Ok(fields)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() || self.name.len() > 128 {
            return Err("Give the template a name (up to 128 bytes).".into());
        }
        let used = self.detect_fields()?;
        if self.fields.len() > MAX_FIELDS {
            return Err("Use at most 32 fields.".into());
        }
        for (i, name) in self.fields.iter().enumerate() {
            if !valid_name(name) || automatic(name) || self.fields[..i].contains(name) {
                return Err(format!(
                    "Field {}: use a unique, non-reserved variable name.",
                    i + 1
                ));
            }
            if !used.contains(name) {
                return Err(format!("Unused field: {name}. Insert it or detect fields."));
            }
        }
        if let Some(name) = used.iter().find(|n| !self.fields.contains(n)) {
            return Err(format!(
                "Unknown variable: {name}. Detect fields to add it."
            ));
        }
        Ok(())
    }

    pub fn preview(&self, values: &[String], time: &TimeValues<'_>) -> Result<Preview, String> {
        self.validate()?;
        let mut result = Preview {
            text: String::new(),
            missing: vec![],
        };
        self.walk(|literal, slot| {
            result.text.push_str(literal);
            if let Some(s) = slot {
                let value = match s.name {
                    "today" => time.today,
                    "yesterday" => time.yesterday,
                    "now" => time.now,
                    _ => self
                        .fields
                        .iter()
                        .position(|name| name == s.name)
                        .and_then(|i| values.get(i))
                        .map(String::as_str)
                        .unwrap_or_default(),
                };
                if value.len() > 16384 {
                    return Err(format!("{} exceeds 16 KiB.", s.name));
                }
                if value.trim().is_empty() {
                    if !result.missing.iter().any(|name| name == s.name) {
                        result.missing.push(s.name.to_owned());
                    }
                    result.text.push_str(s.token);
                } else if let Some(target) = s.quote {
                    result.text.push_str(&quote(target, value));
                } else {
                    result.text.push_str(value);
                }
            }
            if result.text.len() > MAX_PREVIEW {
                return Err("Query exceeds 128 KiB.".into());
            }
            Ok(())
        })?;
        Ok(result)
    }
}

pub fn validate_templates(list: &[QueryTemplate]) -> Result<(), String> {
    if list.len() > MAX_TEMPLATES {
        return Err("Use at most 64 templates.".into());
    }
    for (i, t) in list.iter().enumerate() {
        t.validate()
            .map_err(|e| format!("Template {}: {e}", i + 1))?;
        if list[..i]
            .iter()
            .any(|other| other.name.trim() == t.name.trim())
        {
            return Err(format!("Duplicate template name: {}", t.name));
        }
    }
    Ok(())
}
