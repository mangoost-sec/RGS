use std::{
    ffi::OsString,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

pub const FILE_NAME: &str = "rgs_config.toml";
const PRESETS: &str = include_str!("../presets.toml");

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub rules: Vec<Rule>,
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
    fn from(rule: StoredRule) -> Self {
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
    pub fn embedded() -> Self {
        toml::from_str(PRESETS).expect("embedded preset config must be valid TOML")
    }

    pub fn load(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(toml::from_str(&fs::read_to_string(path)?)?)
    }

    pub fn save(&self, path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        let text = toml::to_string_pretty(self)?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        file.write_all(text.as_bytes())?;
        file.as_file().sync_all()?;
        file.persist(path)?;
        Ok(())
    }
}

pub fn startup_path(args: impl IntoIterator<Item = OsString>) -> io::Result<PathBuf> {
    let mut args = args.into_iter();
    match (args.next(), args.next(), args.next()) {
        (None, None, None) => Ok(std::env::current_exe()?.with_file_name(FILE_NAME)),
        (Some(flag), Some(path), None) if flag == "--config" && !path.is_empty() => {
            std::path::absolute(PathBuf::from(path))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Usage: rgs.exe [--config <path>]",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_roundtrip_and_existing_file_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("правила.toml");
        let mut config = Config::embedded();
        config.rules.push(Rule::draft());
        config.rules.last_mut().unwrap().name = "Сценарий".into();
        config.save(&path).unwrap();
        assert_eq!(Config::load(&path).unwrap(), config);
        config.rules.clear();
        config.save(&path).unwrap();
        assert_eq!(Config::load(&path).unwrap(), config);
    }

    #[test]
    fn legacy_multi_match_is_ignored_on_load_and_omitted_on_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let config = Config::embedded();
        let serialized = toml::to_string_pretty(&config).unwrap();
        for legacy_value in ["true", "false"] {
            let legacy = serialized.replace(
                "[[rules]]",
                &format!("[[rules]]\nmulti_match = {legacy_value}"),
            );
            fs::write(&path, legacy).unwrap();
            let loaded = Config::load(&path).unwrap();
            assert_eq!(loaded, config);
            loaded.save(&path).unwrap();
            assert!(!fs::read_to_string(&path).unwrap().contains("multi_match"));
        }
        fs::write(
            &path,
            serialized.replace("[[rules]]", "[[rules]]\nunknown = true"),
        )
        .unwrap();
        assert!(Config::load(&path).is_err());
    }

    #[test]
    fn startup_paths_preserve_unicode_and_reject_bad_args() {
        assert!(startup_path([]).unwrap().ends_with(FILE_NAME));
        assert!(
            startup_path(["--config".into(), "конфиг.toml".into()])
                .unwrap()
                .ends_with("конфиг.toml")
        );
        assert!(startup_path(["--config".into()]).is_err());
    }
}
