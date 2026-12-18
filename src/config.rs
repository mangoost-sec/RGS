use std::{
    ffi::OsString,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use rgs_core::{Config, MAX_CONFIG, MAX_RULES, templates::validate_templates};
use std::io::Read;
pub const FILE_NAME: &str = "rgs_config.toml";

pub fn load(path: &Path) -> Result<Config, Box<dyn std::error::Error>> {
    let mut text = String::new();
    fs::File::open(path)?
        .take(MAX_CONFIG + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > MAX_CONFIG {
        return Err("Configuration exceeds 1 MiB".into());
    }
    let config: Config = toml::from_str(&text)?;
    if config.rules.len() > MAX_RULES {
        return Err("Configuration exceeds 64 rules".into());
    }
    validate_templates(&config.templates)?;
    Ok(config)
}

pub fn save(config: &Config, path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    validate_templates(&config.templates)?;
    let text = toml::to_string_pretty(config)?;
    if text.len() as u64 > MAX_CONFIG || config.rules.len() > MAX_RULES {
        return Err("Configuration exceeds 1 MiB or 64 rules".into());
    }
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
    use rgs_core::Rule;

    #[test]
    fn toml_roundtrip_and_existing_file_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("правила.toml");
        let mut config = Config::embedded().unwrap();
        config.rules.push(Rule::draft());
        config.rules.last_mut().unwrap().name = "Сценарий".into();
        save(&config, &path).unwrap();
        assert_eq!(load(&path).unwrap(), config);
        config.rules.clear();
        save(&config, &path).unwrap();
        assert_eq!(load(&path).unwrap(), config);
    }

    #[test]
    fn legacy_multi_match_is_ignored_on_load_and_omitted_on_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let config = Config::embedded().unwrap();
        let serialized = toml::to_string_pretty(&config).unwrap();
        for legacy_value in ["true", "false"] {
            let legacy = serialized.replace(
                "[[rules]]",
                &format!("[[rules]]\nmulti_match = {legacy_value}"),
            );
            fs::write(&path, legacy).unwrap();
            let loaded = load(&path).unwrap();
            assert_eq!(loaded, config);
            save(&loaded, &path).unwrap();
            assert!(!fs::read_to_string(&path).unwrap().contains("multi_match"));
        }
        fs::write(
            &path,
            serialized.replace("[[rules]]", "[[rules]]\nunknown = true"),
        )
        .unwrap();
        assert!(load(&path).is_err());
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
#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;
    #[test]
    fn locked_destination_is_not_truncated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        fs::write(&path, "rules = []").unwrap();
        let lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        assert!(save(&Config::embedded().unwrap(), &path).is_err());
        drop(lock);
        assert_eq!(fs::read_to_string(path).unwrap(), "rules = []");
    }
}
