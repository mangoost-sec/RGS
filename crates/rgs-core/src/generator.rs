use std::{fmt, sync::LazyLock};

use regex::Regex;

use crate::parser::Analysis;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Target {
    MaxPatrol,
    Kuma,
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MaxPatrol => "MaxPatrol SIEM",
            Self::Kuma => "KUMA",
        })
    }
}

/// Local memory guard, not a vendor query limit.
pub const MAX_OUTPUT: usize = 8 * 1024 * 1024;
#[derive(Clone)]
pub(crate) struct Mapping {
    fields: Vec<String>,
    template: String,
    mode: Mode,
}
#[derive(Clone, Copy)]
enum Mode {
    List,
    Scalar { like: bool },
}
impl Mapping {
    pub(crate) fn parse(target: Target, fields: &str, template: &str) -> Result<Self, String> {
        let fail = |what: &str| format!("{target}: {what}");
        if fields.len() > 4096 || template.len() > 1024 {
            return Err(fail(
                "mapping exceeds 4096 field bytes or 1024 template bytes",
            ));
        }
        let fields: Vec<_> = fields
            .split(',')
            .map(str::trim)
            .map(str::to_owned)
            .collect();
        if fields.len() > 32
            || fields.iter().any(|f| {
                f.split('.').any(|part| {
                    let mut chars = part.chars();
                    !chars
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
                })
            })
        {
            return Err(fail(
                "Fields: expected 1–32 comma-separated, dotted identifiers",
            ));
        }
        let template = template.trim().replace("{raw_val}", "{val}");
        // Accept a single predicate, not a free-form query language. No comments,
        // nested expressions or quoted list substitutions can change literal context.
        static PREDICATE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"^\{field\} +([A-Za-z]+|!=|=) *(.+)$"#)
                .expect("constant predicate grammar")
        });
        let Some(parts) = PREDICATE.captures(&template) else {
            return Err(fail("Template: expected {field} operator literal"));
        };
        let rhs = &parts[2];
        let mode = match (target, parts[1].to_ascii_lowercase().as_str()) {
            (Target::MaxPatrol, "in") if rhs == "[{list}]" => Mode::List,
            (Target::Kuma, "in") if rhs == "({list})" => Mode::List,
            (Target::Kuma, op @ ("like" | "ilike" | "=" | "!="))
            | (Target::MaxPatrol, op @ ("contains" | "=" | "!=")) => {
                let quote = delimiter(target);
                let Some(inner) = rhs.strip_prefix(quote).and_then(|v| v.strip_suffix(quote))
                else {
                    return Err(fail(&format!("Template: quote {{val}} with {quote}")));
                };
                let Some((before, after)) = inner.split_once("{val}") else {
                    return Err(fail("Template: missing {val}"));
                };
                if [before, after].iter().any(|s| {
                    s.chars()
                        .any(|c| c.is_control() || [quote, '\\', '{', '}'].contains(&c))
                }) {
                    return Err(fail("Template: unsafe literal or unexpected placeholder"));
                }
                Mode::Scalar {
                    like: matches!(op, "like" | "ilike"),
                }
            }
            _ => return Err(fail("Template: unsupported operator or list placement")),
        };
        Ok(Self {
            fields,
            template,
            mode,
        })
    }
}
fn delimiter(target: Target) -> char {
    match target {
        Target::MaxPatrol => '"',
        Target::Kuma => '\'',
    }
}

struct Output(String);
impl Output {
    fn push(&mut self, part: &str) -> Result<(), String> {
        if part.len() > MAX_OUTPUT - self.0.len() {
            return Err(
                "Filter exceeds 8 MiB local limit; split the input. SIEM limits may be lower."
                    .into(),
            );
        }
        self.0.push_str(part);
        Ok(())
    }
}
impl Analysis {
    pub fn render(&self, target: Target, cancelled: impl Fn() -> bool) -> Result<String, String> {
        if let Some(error) = self.invalid.first() {
            return Err(error.clone());
        }
        let (open, close, join, between) = match target {
            Target::MaxPatrol => ("(", ")", " or ", " or "),
            Target::Kuma => ("(\n  ", "\n)", "\n  OR ", "\nOR "),
        };
        let mut out = Output(String::new());
        for (rule, values) in self.rules.iter().zip(&self.included) {
            if values.is_empty() {
                continue;
            }
            let mapping = match target {
                Target::MaxPatrol => &rule.mp,
                Target::Kuma => &rule.kuma,
            }
            .as_ref()
            .map_err(Clone::clone)?;
            if !out.0.is_empty() {
                out.push(between)?
            }
            out.push(open)?;
            let mut first = true;
            let mut clause = |token: &str, value: &str| -> Result<(), String> {
                for field in &mapping.fields {
                    if !first {
                        out.push(join)?
                    }
                    first = false;
                    // Substitutions are data, never scanned for further placeholders.
                    let (left, right) = mapping
                        .template
                        .split_once(token)
                        .ok_or("Invalid mapping")?;
                    out.push(&left.replace("{field}", field))?;
                    out.push(value)?;
                    out.push(right)?;
                }
                Ok(())
            };
            match mapping.mode {
                Mode::List => {
                    let mut list = Output(String::new());
                    for (i, value) in values.iter().enumerate() {
                        if cancelled() {
                            return Err("Cancelled".into());
                        }
                        if i > 0 {
                            list.push(", ")?
                        }
                        list.push(&quote(target, value))?;
                    }
                    clause("{list}", &list.0)?;
                }
                Mode::Scalar { like } => {
                    for value in values {
                        if cancelled() {
                            return Err("Cancelled".into());
                        }
                        let pattern;
                        let literal = if like {
                            pattern = escape_like(value);
                            &pattern
                        } else {
                            value
                        };
                        clause("{val}", &escape_literal(target, delimiter(target), literal))?;
                    }
                }
            }
            out.push(close)?;
        }
        Ok(out.0)
    }
}
fn escape_like(value: &str) -> String {
    let mut pattern = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '%' | '_' | '\\') {
            pattern.push('\\');
        }
        pattern.push(ch);
    }
    pattern
}

pub(crate) fn quote(target: Target, value: &str) -> String {
    let delimiter = if target == Target::MaxPatrol {
        '"'
    } else {
        '\''
    };
    format!(
        "{delimiter}{}{delimiter}",
        escape_literal(target, delimiter, value)
    )
}

fn escape_literal(target: Target, delimiter: char, value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    let mut slashes = 0;
    while let Some(ch) = chars.next() {
        match ch {
            '\\' if target == Target::MaxPatrol => {
                // Preserve ordinary PDQL path separators per the requested dialect,
                // but don't let a backslash run consume a literal/closing quote.
                slashes += 1;
                if matches!(chars.peek(), Some('\\')) {
                    continue;
                }
                let count = if chars.peek().is_none_or(|&next| next == delimiter) {
                    slashes * 2
                } else {
                    slashes
                };
                out.extend(std::iter::repeat_n('\\', count));
                slashes = 0;
            }
            ch if ch == delimiter => {
                out.push('\\');
                out.push(ch);
            }
            '\\' => out.push_str(r"\\"),
            '\0' => out.push_str(r"\0"),
            '\r' => out.push_str(r"\r"),
            '\n' => out.push_str(r"\n"),
            '\t' => out.push_str(r"\t"),
            ch => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CompiledRule, Selection, analyze};
    fn build(target: Target, rules: &[Selection], input: &str) -> String {
        analyze(input, rules, || false)
            .unwrap()
            .render(target, || false)
            .unwrap()
    }
    fn defaults() -> Vec<Selection> {
        crate::Config::embedded()
            .unwrap()
            .rules
            .into_iter()
            .map(|r| Selection::new(CompiledRule::new(r), true))
            .collect()
    }
    #[test]
    fn maxpatrol_golden_preserves_path_separators_and_first_seen_order() {
        let rules = defaults();
        assert_eq!(
            build(
                Target::MaxPatrol,
                &rules,
                "2.2.2.2\n1[.]1.1.1\nC:\\Temp\\evil.exe"
            ),
            r#"(src.ip in ["2.2.2.2", "1.1.1.1"] or dst.ip in ["2.2.2.2", "1.1.1.1"] or external_src.ip in ["2.2.2.2", "1.1.1.1"] or external_dst.ip in ["2.2.2.2", "1.1.1.1"]) or (object.fullpath contains "C:\Temp\evil.exe")"#
        );
        assert_eq!(quote(Target::MaxPatrol, "a\\\"b\\"), r#""a\\\"b\\""#);
    }

    #[test]
    fn kuma_golden_escapes_sql_literals_and_like_patterns_separately() {
        let rules = defaults();
        let out = build(
            Target::Kuma,
            &rules,
            "1.1.1.1\n2.2.2.2\nC:\\Temp\\o'ne_il%25.exe",
        );
        assert_eq!(
            out,
            r"(
  SourceAddress IN ('1.1.1.1', '2.2.2.2')
  OR DestinationAddress IN ('1.1.1.1', '2.2.2.2')
  OR SourceTranslatedAddress IN ('1.1.1.1', '2.2.2.2')
  OR DestinationTranslatedAddress IN ('1.1.1.1', '2.2.2.2')
)
OR (
  DestinationProcessName ILIKE '%C:\\\\Temp\\\\o\'ne\\_il\\%25.exe%'
  OR SourceProcessName ILIKE '%C:\\\\Temp\\\\o\'ne\\_il\\%25.exe%'
  OR DeviceCustomString4 ILIKE '%C:\\\\Temp\\\\o\'ne\\_il\\%25.exe%'
  OR FilePath ILIKE '%C:\\\\Temp\\\\o\'ne\\_il\\%25.exe%'
)"
        );
        assert_eq!(quote(Target::Kuma, r"C:\new\test"), r"'C:\\new\\test'");
    }
}

#[cfg(test)]
mod limits {
    use super::*;
    #[test]
    fn byte_limit_is_inclusive_and_never_partially_appends() {
        let mut out = Output("a".repeat(MAX_OUTPUT - 2));
        out.push("Я").unwrap();
        assert!(out.push("x").is_err());
        assert_eq!(out.0.len(), MAX_OUTPUT);
    }
}
