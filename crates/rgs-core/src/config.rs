use serde::{Deserialize, Serialize};

pub const MAX_RULES: usize = 64;
pub const MAX_CONFIG: u64 = 1024 * 1024;
pub(crate) const PRESETS: &str = include_str!("../../../presets.toml");

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub rules: Vec<Rule>,
    #[serde(default = "crate::templates::examples")]
    pub templates: Vec<crate::templates::QueryTemplate>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(from = "StoredRule")]
pub struct Rule {
    pub name: String,
    pub enabled: bool,
    pub pattern: String,
    pub mp_fields: String,
    pub mp_template: String,
    pub kuma_fields: String,
    pub kuma_template: String,
}

// Accept the retired setting only on input, without relaxing unknown-field checks.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRule {
    name: String,
    enabled: bool,
    #[serde(default, rename = "multi_match")]
    _legacy_multi_match: serde::de::IgnoredAny,
    pattern: String,
    mp_fields: String,
    mp_template: String,
    kuma_fields: String,
    kuma_template: String,
}

impl From<StoredRule> for Rule {
    fn from(mut rule: StoredRule) -> Self {
        // Only migrate the old extended-mode Domain prefix, not arbitrary
        // fragments in custom rules. Preserve user edits to the TLD list.
        const OLD_LABELS: &str = r"(?:[a-z0-9[\p{Cyrillic}&&\p{L}]](?:[a-z0-9\-[\p{Cyrillic}&&\p{L}]]{0,61}[a-z0-9[\p{Cyrillic}&&\p{L}]])?\.)+";
        const PCRE_LABELS: &str = r"(?: (?:[a-z0-9]|(?=\p{Cyrillic})\p{L}) (?: (?:[a-z0-9-]|(?=\p{Cyrillic})\p{L}){0,61} (?:[a-z0-9]|(?=\p{Cyrillic})\p{L}) )? \. )+";
        if let Some((header, body)) = rule.pattern.split_once('\n')
            && header.trim_end() == "(?ix)^"
            && body.starts_with(OLD_LABELS)
        {
            let start = header.len() + 1;
            rule.pattern
                .replace_range(start..start + OLD_LABELS.len(), PCRE_LABELS);
        }
        Self {
            name: rule.name,
            enabled: rule.enabled,
            pattern: rule.pattern,
            mp_fields: rule.mp_fields,
            mp_template: rule.mp_template,
            kuma_fields: rule.kuma_fields,
            kuma_template: rule.kuma_template,
        }
    }
}

impl Rule {
    pub fn draft() -> Self {
        Self {
            name: "New rule".into(),
            enabled: false,
            pattern: String::new(),
            mp_fields: String::new(),
            mp_template: "{field} in [{list}]".into(),
            kuma_fields: String::new(),
            kuma_template: "{field} IN ({list})".into(),
        }
    }

    pub fn display_name(&self) -> &str {
        if self.name.trim().is_empty() {
            "(Unnamed rule)"
        } else {
            self.name.trim()
        }
    }
}

impl Config {
    pub fn embedded() -> Result<Self, toml::de::Error> {
        toml::from_str(PRESETS)
    }
}

impl Config {
    /// Compile every rule, including drafts, for the configuration editor.
    /// Callers decide how to surface diagnostics; disabled drafts do not block rendering.
    pub fn compile_rules(&self) -> Vec<crate::CompiledRule> {
        self.rules
            .iter()
            .cloned()
            .map(crate::CompiledRule::new)
            .collect()
    }
}
