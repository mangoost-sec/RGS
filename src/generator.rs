use std::{fmt, sync::LazyLock};

use regex::Regex;

use crate::parser::{ActiveRule, Analysis};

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

pub fn generate(target: Target, rules: &[ActiveRule], input: &Analysis) -> Result<String, String> {
    let mut groups = Vec::new();
    for (entry, values) in rules.iter().zip(&input.included) {
        if values.is_empty() {
            continue;
        }
        let rule = &entry.rule;
        let (fields, template) = match target {
            Target::MaxPatrol => (&rule.mp_fields, &rule.mp_template),
            Target::Kuma => (&rule.kuma_fields, &rule.kuma_template),
        };
        let fields: Vec<_> = fields
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let uses_list = template.contains("{list}");
        let uses_single = template.contains("{val}") || template.contains("{raw_val}");
        if fields.is_empty()
            || fields.iter().any(|field| field.contains(['\r', '\n']))
            || !template.contains("{field}")
            || uses_list == uses_single
        {
            return Err(format!(
                "{} ({target}): provide fields and a template with {{field}} and either {{list}} or {{val}}.",
                rule.display_name(),
            ));
        }

        let mut clauses = Vec::new();
        if uses_list {
            let list = values
                .iter()
                .map(|value| quote(target, value))
                .collect::<Vec<_>>()
                .join(", ");
            for field in fields {
                clauses.push(expand(target, template, field, "", &list));
            }
        } else {
            for value in values {
                for field in &fields {
                    clauses.push(expand(target, template, field, value, ""));
                }
            }
        }
        match target {
            Target::MaxPatrol => groups.push(format!("({})", clauses.join(" or "))),
            Target::Kuma => groups.push(format!("(\n  {}\n)", clauses.join("\n  OR "))),
        }
    }
    Ok(groups.join(match target {
        Target::MaxPatrol => " or ",
        Target::Kuma => "\nOR ",
    }))
}

fn expand(target: Target, template: &str, field: &str, value: &str, list: &str) -> String {
    static TOKENS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"\{(?:field|list|val|raw_val)\}|\\[\\'"]|['"]|\r\n?|\n"#).unwrap()
    });
    let template = template.trim();
    let mut delimiter = None;
    // Track quotes in the template only; inserted text is never scanned for tokens.
    TOKENS
        .replace_all(template, |captures: &regex::Captures<'_>| {
            let token = captures.get(0).unwrap();
            match token.as_str() {
                "{field}" => field.to_owned(),
                "{list}" => list.to_owned(),
                "{val}" | "{raw_val}" => {
                    let Some(quote) = delimiter else {
                        return value.to_owned();
                    };
                    if target == Target::Kuma
                        && quote == '\''
                        && template[..token.start()].ends_with("'%")
                        && template[token.end()..].starts_with("%'")
                    {
                        escape_literal(target, quote, &escape_like(value))
                    } else {
                        escape_literal(target, quote, value)
                    }
                }
                quote @ ("\"" | "'") => {
                    let ch = quote.as_bytes()[0] as char;
                    delimiter = match delimiter {
                        Some(active) if active == ch => None,
                        None => Some(ch),
                        other => other,
                    };
                    quote.to_owned()
                }
                "\r" | "\n" | "\r\n" => " ".into(),
                escaped_quote_or_slash => escaped_quote_or_slash.to_owned(),
            }
        })
        .into_owned()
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

fn quote(target: Target, value: &str) -> String {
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
    use crate::{config::Rule, parser::analyze};

    fn build(target: Target, rules: &[ActiveRule], input: &str) -> String {
        generate(target, rules, &analyze(input, rules)).unwrap()
    }

    fn defaults() -> Vec<ActiveRule> {
        crate::config::Config::embedded()
            .rules
            .into_iter()
            .map(ActiveRule::new)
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

    #[test]
    fn explicit_template_quotes_escape_literal_and_pattern_values() {
        assert_eq!(
            expand(
                Target::MaxPatrol,
                r#"{field} contains "{val}""#,
                "uri",
                "a\"b\\",
                ""
            ),
            r#"uri contains "a\"b\\""#
        );
        let value = r"a'b_%\z";
        assert_eq!(
            expand(Target::Kuma, "{field} = 'prefix {val}'", "Raw", value, ""),
            r"Raw = 'prefix a\'b_%\\z'"
        );
        for template in ["{field} ILIKE '%{val}%'", "{field} ILIKE '%{raw_val}%'"] {
            assert_eq!(
                expand(Target::Kuma, template, "Raw", value, ""),
                r"Raw ILIKE '%a\'b\\_\\%\\\\z%'"
            );
        }
        assert_eq!(
            expand(Target::Kuma, r"{field} = 'a\' {val}'", "Raw", "b'", ""),
            r"Raw = 'a\' b\''"
        );
    }

    #[test]
    fn bare_value_and_legacy_alias_do_not_add_quotes_or_recurse() {
        let rules = [ActiveRule::new(Rule {
            enabled: true,
            pattern: ".+".into(),
            kuma_fields: " a, , b , ".into(),
            kuma_template: "{field} = {raw_val} OR {field} = {val}".into(),
            ..Rule::draft()
        })];
        assert_eq!(
            build(Target::Kuma, &rules, "x\\{field}"),
            "(\n  a = x\\{field} OR a = x\\{field}\n  OR b = x\\{field} OR b = x\\{field}\n)"
        );
        let analysis = analyze("unconfigured filter", &rules);
        assert!(generate(Target::MaxPatrol, &rules, &analysis).is_err());
        assert_eq!(build(Target::MaxPatrol, &rules, ""), "");
    }
}
