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
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    pub enabled: bool,
    #[serde(default)]
    pub multi_match: bool,
    pub pattern: String,
    pub mp_fields: String,
    pub mp_template: String,
    pub kuma_fields: String,
    pub kuma_template: String,
}

impl Rule {
    pub fn draft() -> Self {
        Self {
            name: "New rule".into(),
            enabled: false,
            multi_match: true,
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
    fn legacy_toml_loads_as_exclusive_and_new_rules_start_as_multi_match() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        fs::write(
            &path,
            r#"
[[rules]]
name = "Legacy"
enabled = true
pattern = '.*'
mp_fields = "body"
mp_template = "{field} contains {val}"
kuma_fields = "Raw"
kuma_template = "{field} ILIKE '%{raw_val}%'"
"#,
        )
        .unwrap();
        assert!(!Config::load(&path).unwrap().rules[0].multi_match);
        assert!(Rule::draft().multi_match);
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
