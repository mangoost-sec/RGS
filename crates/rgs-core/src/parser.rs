use std::{
    borrow::Cow,
    collections::HashSet,
    fmt,
    sync::{Arc, LazyLock},
};

use regex::Regex;
use url::{Host, Url};

use crate::{
    MAX_RULES,
    config::Rule,
    generator::{Mapping, Target},
    pcre::{Matcher, Pattern},
};

pub const MAX_INPUT: usize = 4 * 1024 * 1024;
pub const MAX_LINE: usize = 16 * 1024;
const MAX_ROWS: usize = 50_000;

#[derive(Clone)]
pub struct CompiledRule {
    rule: Rule,
    regex: Result<Arc<Pattern>, String>,
    pub(crate) mp: Result<Mapping, String>,
    pub(crate) kuma: Result<Mapping, String>,
}
impl CompiledRule {
    pub fn new(rule: Rule) -> Self {
        Self::update(rule, None)
    }
    pub fn update(rule: Rule, previous: Option<&Self>) -> Self {
        let regex = match previous {
            Some(old) if rule.pattern == old.rule.pattern => old.regex.clone(),
            _ => Pattern::compile(&rule.pattern).map(Arc::new),
        };
        let mp = Mapping::parse(Target::MaxPatrol, &rule.mp_fields, &rule.mp_template);
        let kuma = Mapping::parse(Target::Kuma, &rule.kuma_fields, &rule.kuma_template);
        Self {
            rule,
            regex,
            mp,
            kuma,
        }
    }
    pub fn rule(&self) -> &Rule {
        &self.rule
    }
    pub fn test(&self, sample: &str) -> Result<bool, &str> {
        if sample.len() > MAX_LINE {
            return Err("Sample exceeds 16 KiB");
        }
        let pattern = self.regex.as_ref().map_err(String::as_str)?;
        Matcher::new()?.matches(pattern, sample)
    }
    pub fn error(&self) -> Option<&str> {
        self.regex
            .as_ref()
            .err()
            .or_else(|| self.mp.as_ref().err())
            .or_else(|| self.kuma.as_ref().err())
            .map(String::as_str)
    }
}
#[derive(Clone)]
pub struct Selection {
    pub compiled: Arc<CompiledRule>,
    pub checked: bool,
}
impl Selection {
    pub fn new(compiled: CompiledRule, checked: bool) -> Self {
        Self {
            compiled: Arc::new(compiled),
            checked,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum Reason {
    Unrecognized,
    CategoryUnchecked(Vec<String>),
    DuplicateRemoved,
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unrecognized => f.write_str("Unrecognized"),
            Self::CategoryUnchecked(names) => {
                write!(f, "Category unchecked ({})", names.join(", "))
            }
            Self::DuplicateRemoved => f.write_str("Duplicate removed"),
        }
    }
}

pub struct Omitted {
    pub line: usize,
    pub original: String,
    pub normalized: Option<String>,
    pub host: Option<String>,
    pub reason: Reason,
}

#[derive(Default)]
pub struct Analysis {
    pub raw: usize,
    pub blank: usize,
    pub duplicates: usize,
    pub refanged: usize,
    pub unrecognized: usize,
    pub unchecked: usize,
    pub counts: Vec<usize>,
    pub(crate) rules: Vec<Arc<CompiledRule>>,
    pub(crate) included: Vec<Vec<String>>,
    pub warnings: Vec<String>,
    pub invalid: Vec<String>,
    pub omitted: Vec<Omitted>,
}

impl Analysis {
    pub fn covered(&self) -> usize {
        self.matched() - self.unchecked
    }
    pub fn emitted(&self) -> usize {
        self.included.iter().map(Vec::len).sum()
    }
    pub fn values(&self) -> impl Iterator<Item = (&Rule, &[String])> {
        self.rules
            .iter()
            .zip(&self.included)
            .map(|(r, v)| (&r.rule, v.as_slice()))
    }
    pub fn unique(&self) -> usize {
        self.raw - self.blank - self.duplicates
    }

    pub fn matched(&self) -> usize {
        self.unique() - self.unrecognized
    }
}

pub fn analyze(
    input: &str,
    rules: &[Selection],
    cancelled: impl Fn() -> bool,
) -> Result<Analysis, String> {
    if input.len() > MAX_INPUT || rules.len() > MAX_RULES {
        return Err("Maximum input: 4 MiB and 64 rules".into());
    }
    let mut budget = 32 * 1024 * 1024usize;
    let mut result = Analysis {
        rules: rules.iter().map(|r| r.compiled.clone()).collect(),
        counts: vec![0; rules.len()],
        included: vec![Vec::new(); rules.len()],
        ..Analysis::default()
    };
    for (i, entry) in rules.iter().enumerate() {
        if entry.compiled.rule.enabled
            && let Some(error) = entry.compiled.error()
        {
            result.invalid.push(format!(
                "Rule #{} ({}): {error}",
                i + 1,
                entry.compiled.rule.display_name()
            ));
        }
    }
    let mut enabled: Vec<_> = rules
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.compiled.rule.enabled)
        .filter_map(|(index, entry)| {
            Some((index, entry.compiled.regex.as_ref().ok()?, HashSet::new()))
        })
        .collect();
    let mut matcher = Matcher::new()?;
    let mut seen_lines = HashSet::new();
    let mut unchecked = Vec::new();
    for (index, original) in input
        .split_inclusive(['\r', '\n'])
        .filter_map({
            let mut cr = false;
            move |part| {
                let skip = cr && part == "\n";
                cr = part.ends_with('\r');
                (!skip).then(|| part.trim_end_matches(['\r', '\n']))
            }
        })
        .enumerate()
    {
        result.raw += 1;
        if cancelled() {
            return Err("Cancelled".into());
        }
        if result.raw > MAX_ROWS || original.len() > MAX_LINE {
            return Err(format!(
                "Line {}: maximum 50,000 lines, 16 KiB per line",
                result.raw
            ));
        }
        let line = if index == 0 {
            original.strip_prefix('\u{feff}').unwrap_or(original)
        } else {
            original
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            result.blank += 1;
            continue;
        }
        if trimmed.chars().any(|c| c.is_control() && c != '\t') {
            return Err(format!("Line {}: unsupported control character", index + 1));
        }
        if trimmed.ends_with([',', ';', '!', ')']) && result.warnings.len() < 3 {
            result.warnings.push(format!(
                "Line {}: trailing punctuation preserved",
                index + 1
            ));
        }
        let refanged = refang(trimmed);
        result.refanged += usize::from(refanged != trimmed);
        let normalized = normalize_hash(refanged);
        let host = extract_url_host(&normalized);

        let reason = if !seen_lines.insert(normalized.clone()) {
            result.duplicates += 1;
            Reason::DuplicateRemoved
        } else {
            unchecked.clear();
            let mut included = false;
            for (index, regex, seen_values) in &mut enabled {
                let index = *index;
                // Prefer the full line within each rule. A broad regex such as `.*`
                // keeps the URL itself rather than also adding a synthetic host.
                let mut matches = |value: &str| {
                    matcher.matches(regex, value).map_err(|error| {
                        format!(
                            "Line {}, rule #{} ({}): {error}",
                            result.raw,
                            index + 1,
                            rules[index].compiled.rule.display_name()
                        )
                    })
                };
                let value = if matches(&normalized)? {
                    normalized.as_ref()
                } else if let Some(host) = host.as_deref()
                    && matches(host)?
                {
                    host
                } else {
                    continue;
                };
                let first = !seen_values.contains(value);
                if first {
                    budget = budget
                        .checked_sub(value.len() + 64)
                        .ok_or("Match budget exceeded; split input")?;
                    seen_values.insert(value.to_owned());
                }
                result.counts[index] += usize::from(first);
                if rules[index].checked {
                    // A previously emitted host still covers this line.
                    included = true;
                    if first {
                        result.included[index].push(value.to_owned());
                    }
                } else if !included {
                    unchecked.push(index);
                }
            }
            if included {
                continue;
            }
            if unchecked.is_empty() {
                result.unrecognized += 1;
                Reason::Unrecognized
            } else {
                result.unchecked += 1;
                for &i in &unchecked {
                    budget = budget
                        .checked_sub(rules[i].compiled.rule.name.len() + 32)
                        .ok_or("Report budget exceeded; split input")?;
                }
                Reason::CategoryUnchecked(
                    unchecked
                        .iter()
                        .map(|&index| rules[index].compiled.rule.display_name().into())
                        .collect(),
                )
            }
        };
        result.omitted.push(Omitted {
            line: index + 1,
            original: original.into(),
            host,
            normalized: (normalized != original).then(|| normalized.into_owned()),
            reason,
        });
    }
    Ok(result)
}

fn extract_url_host(value: &str) -> Option<String> {
    let (scheme, rest) = value.split_once("://")?;
    if !["http", "https", "ftp", "ftps", "ws", "wss"]
        .iter()
        .any(|supported| scheme.eq_ignore_ascii_case(supported))
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    // Don't let the URL parser repair missing authorities, whitespace, or backslashes in hosts.
    if authority.is_empty()
        || authority.starts_with('@')
        || authority.matches('@').count() > 1
        || authority.ends_with(':')
        || rest.contains(['\\', '"', '<', '>'])
        || rest.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return None;
    }
    // Use the same authority parser for all supported schemes, including FTPS.
    let url = Url::parse(&format!("http://{rest}")).ok()?;
    match url.host()? {
        Host::Domain(name) if is_hostname(name) => Some(name.to_ascii_lowercase()),
        Host::Domain(_) => None,
        // Do not turn shorthand, octal or integer input into synthetic IPv4 IoCs.
        Host::Ipv4(addr) => {
            let host = authority.rsplit('@').next()?.split(':').next()?;
            (host.parse() == Ok(addr)).then(|| addr.to_string())
        }
        Host::Ipv6(addr) => Some(addr.to_string()),
    }
}

fn is_hostname(value: &str) -> bool {
    // The URL parser handles IDNA; require ordinary DNS labels in its ASCII result.
    let name = value.strip_suffix('.').unwrap_or(value);
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn normalize_hash(value: Cow<'_, str>) -> Cow<'_, str> {
    if matches!(value.len(), 32 | 40 | 64)
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        && value.bytes().any(|byte| byte.is_ascii_uppercase())
    {
        Cow::Owned(value.to_ascii_lowercase())
    } else {
        value
    }
}

fn refang(value: &str) -> Cow<'_, str> {
    static PATH_PREFIX: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(?:[A-Za-z]:[\\/]|\\\\|/)").unwrap());
    static TOKENS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\[:\]|\(:\)|\[at\]|\[@\]").unwrap()
    });
    static SCHEME: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)^h(?:xx|tt)p(s?)(?:://|\[://\])").unwrap());

    // Explicit filesystem paths use these strings literally, not as network defangs.
    if PATH_PREFIX.is_match(value) {
        return Cow::Borrowed(value);
    }
    let refanged = TOKENS.replace_all(value, |m: &regex::Captures<'_>| {
        match m[0].as_bytes()[1].to_ascii_lowercase() {
            b':' => ":",
            b'a' | b'@' => "@",
            _ => ".",
        }
    });
    let Some(scheme) = SCHEME.captures(&refanged) else {
        return refanged;
    };
    let matched = scheme.get(0).unwrap();
    let prefix = if scheme[1].is_empty() {
        "http://"
    } else {
        "https://"
    };
    if matched.as_str() == prefix {
        refanged
    } else {
        Cow::Owned(format!("{prefix}{}", &refanged[matched.end()..]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn selected(rule: Rule) -> Selection {
        Selection::new(CompiledRule::new(rule), true)
    }
    fn enable(entry: &mut Selection, enabled: bool) {
        let mut rule = entry.compiled.rule.clone();
        rule.enabled = enabled;
        *entry = selected(rule);
    }
    fn analyze(input: &str, rules: &[Selection]) -> Analysis {
        super::analyze(input, rules, || false).unwrap()
    }
    fn defaults() -> Vec<Selection> {
        Config::embedded()
            .unwrap()
            .rules
            .into_iter()
            .map(selected)
            .collect()
    }

    fn rule_index(rules: &[Selection], name: &str) -> usize {
        rules
            .iter()
            .position(|entry| entry.compiled.rule.name == name)
            .unwrap()
    }

    #[test]
    fn refangs_supported_tokens_and_preserves_explicit_paths() {
        for (original, expected) in [
            ("HXXPS[://]host[DOT]org", "https://host.org"),
            ("hxxp://host{.}org", "http://host.org"),
            ("hxxps://host(.)org", "https://host.org"),
            ("hxxp[://]host(dot)org", "http://host.org"),
            ("http[://]host[.]org", "http://host.org"),
            ("HTTPS[://]host[:]443", "https://host:443"),
            ("2001(:)(:)1", "2001::1"),
            ("who[AT]host[.]org", "who@host.org"),
            ("who[@]host[.]org", "who@host.org"),
            (r"C:\Program Files (x86)\", r"C:\Program Files (x86)\"),
            (r"C:\Temp\[work]\[dot].exe", r"C:\Temp\[work]\[dot].exe"),
            (r"\\host\share\[@]", r"\\host\share\[@]"),
            ("/tmp/[at]", "/tmp/[at]"),
        ] {
            assert_eq!(refang(original), expected, "{original}");
        }
    }

    #[test]
    fn first_seen_dedup_and_omissions_have_original_line_numbers() {
        let mut rules = defaults();
        rules[1].checked = false;
        let result = analyze(
            " \r\n 1[.]1.1.1 \r\n2.2.2.2\r\n1.1.1.1\r\n?\r\nb.EXE\r\na.exe\r\nb.EXE",
            &rules,
        );
        assert_eq!(
            (result.raw, result.blank, result.unique(), result.matched()),
            (8, 1, 5, 4)
        );
        assert_eq!(
            (result.duplicates, result.refanged, result.unchecked),
            (2, 1, 2)
        );
        assert_eq!(result.counts[1], 2);
        assert!(result.included[1].is_empty());
        assert_eq!(
            result.included[rule_index(&rules, "Process")],
            ["b.EXE", "a.exe"]
        );
        assert_eq!(result.omitted[0].original, " 1[.]1.1.1 ");
        assert_eq!(result.omitted[0].normalized.as_deref(), Some("1.1.1.1"));
        assert_eq!(
            result
                .omitted
                .iter()
                .map(|row| (row.line, row.reason.to_string()))
                .collect::<Vec<_>>(),
            [
                (2, "Category unchecked (IPv4)"),
                (3, "Category unchecked (IPv4)"),
                (4, "Duplicate removed"),
                (5, "Unrecognized"),
                (8, "Duplicate removed"),
            ]
            .map(|(line, reason)| (line, reason.to_owned()))
        );
    }

    #[test]
    fn presets_distinguish_processes_filenames_and_domains() {
        let rules = defaults();
        for entry in &rules {
            assert!(
                entry.compiled.regex.is_ok(),
                "{}: {:?}",
                entry.compiled.rule.name,
                entry.compiled.error()
            );
            assert_eq!(
                entry.compiled.rule.enabled,
                entry.compiled.rule.name != "Raw"
            );
        }
        for (input, normalized, category) in [
            ("evil.com", "evil.com", "Domain"),
            ("archive.zip", "archive.zip", "Filename"),
            ("svchost.exe", "svchost.exe", "Process"),
            ("updater.SCR", "updater.SCR", "Process"),
            ("config_stealer.dll", "config_stealer.dll", "Filename"),
            ("lib.so.2.1", "lib.so.2.1", "Filename"),
            ("сценарий.ps1", "сценарий.ps1", "Filename"),
            ("user[at]example[.]org", "user@example.org", "Email"),
            (r"C:\Windows\a.exe", r"C:\Windows\a.exe", "Windows Path"),
            (r"\\host\share\a.exe", r"\\host\share\a.exe", "Windows Path"),
            ("/tmp/a.exe", "/tmp/a.exe", "Linux Path"),
        ] {
            let result = analyze(input, &rules);
            assert_eq!(result.counts.iter().sum::<usize>(), 1, "{input}");
            assert_eq!(result.included[rule_index(&rules, category)], [normalized]);
            assert!(result.omitted.is_empty());
        }
    }

    #[test]
    fn urls_match_full_and_host_without_synthetic_raw_or_duplicate_rule_values() {
        let mut rules = defaults();
        let raw = rule_index(&rules, "Raw");
        enable(&mut rules[raw], true);
        let mut custom = rules[rule_index(&rules, "Domain")].compiled.rule.clone();
        custom.name = "Also a host".into();
        rules.push(selected(custom));
        let full = [
            "https://evil.example.com/path?id=1_2",
            "http://5.1.2.3:8080/beacon.exe",
            "http://[2001:DB8::1]:443/x",
            "https://evil.example.com/another",
        ];
        let result = analyze(
            "evil.example.com\nhxxps://evil[.]example[.]com/path?id=1_2\nhttp://5.1.2.3:8080/beacon.exe\nhttp://[2001:DB8::1]:443/x\nhttps://evil.example.com/another\n5.1.2.3\n2001:db8::1\nhttps://evil.example.com/path?id=1_2",
            &rules,
        );
        for (category, host) in [
            ("Domain", "evil.example.com"),
            ("Also a host", "evil.example.com"),
            ("IPv4", "5.1.2.3"),
            ("IPv6", "2001:db8::1"),
        ] {
            let index = rule_index(&rules, category);
            assert_eq!(result.included[index], [host]);
            assert_eq!(result.counts[index], 1);
        }
        assert_eq!(result.included[rule_index(&rules, "URL")], full);
        assert!(result.included[rule_index(&rules, "Process")].is_empty());
        assert_eq!(
            result.included[raw],
            [
                "evil.example.com",
                full[0],
                full[1],
                full[2],
                full[3],
                "5.1.2.3",
                "2001:db8::1"
            ]
        );
        assert_eq!(result.duplicates, 1);
        assert_eq!(result.omitted.len(), 1);
        assert_eq!(result.omitted[0].reason, Reason::DuplicateRemoved);
    }

    #[test]
    fn urls_are_included_if_either_full_or_host_rule_is_checked() {
        let mut rules = defaults();
        let url = rule_index(&rules, "URL");
        let domain = rule_index(&rules, "Domain");
        let ipv4 = rule_index(&rules, "IPv4");
        let input = "https://evil.example.com/path?id=1_2\nhttp://5.1.2.3:8080/beacon.exe\nhttps://evil.example.com/another";
        let result = analyze(input, &rules);
        assert_eq!(result.included[url].len(), 3);
        assert_eq!(result.included[domain], ["evil.example.com"]);
        assert_eq!(result.included[ipv4], ["5.1.2.3"]);
        assert!(result.omitted.is_empty());

        rules[url].checked = false;
        let result = analyze(input, &rules);
        assert!(result.included[url].is_empty());
        assert_eq!(result.included[domain], ["evil.example.com"]);
        assert_eq!(result.included[ipv4], ["5.1.2.3"]);
        assert!(result.omitted.is_empty());

        rules[domain].checked = false;
        rules[ipv4].checked = false;
        let result = analyze(input, &rules);
        assert_eq!(result.unchecked, 3);
        assert_eq!(
            result.omitted[0].reason.to_string(),
            "Category unchecked (URL, Domain)"
        );
        assert_eq!(
            result.omitted[1].reason.to_string(),
            "Category unchecked (URL, IPv4)"
        );
        assert_eq!(
            result.omitted[2].reason.to_string(),
            "Category unchecked (URL, Domain)"
        );

        rules[url].checked = true;
        assert!(analyze(input, &rules).omitted.is_empty());
    }

    #[test]
    fn extracts_hosts_for_supported_schemes_and_rejects_malformed_urls() {
        let rules = defaults();
        for scheme in ["HTTP", "https", "FTP", "ftps", "Ws", "wss"] {
            let url = format!("{scheme}://user:p%40ss@EXAMPLE.ORG:8080/x?at=@#fragment");
            assert_eq!(extract_url_host(&url).as_deref(), Some("example.org"));
            let result = analyze(&url, &rules);
            assert_eq!(result.counts[rule_index(&rules, "URL")], 1);
            assert_eq!(
                result.included[rule_index(&rules, "Domain")],
                ["example.org"]
            );
        }
        assert_eq!(
            extract_url_host("http://[2001:DB8::A]:443#fragment").as_deref(),
            Some("2001:db8::a")
        );
        for invalid in [
            "http://example.org:wrong/path",
            "http://example.org:/path",
            "http://127.1/",
            "https://010.0.0.1/",
            "http://a@b@example.org/",
            "https://bad-.example.org/",
            "http://example.org:65536/",
            "http:///path",
            "http://user@/path",
            "http://[::xx]:80/",
            "http://example.org:65536/x",
            "http://bad host/path",
            "http://example.org/invalid path",
            "http://example..org/path",
            r"http://bad\example.org/x",
            "mailto://name@example.org",
        ] {
            assert_eq!(extract_url_host(invalid), None, "{invalid}");
            assert_eq!(analyze(invalid, &rules).matched(), 0, "{invalid}");
        }
    }

    #[test]
    fn omissions_preserve_original_url_and_list_the_unchecked_category() {
        let mut rules = defaults();
        let domain = rule_index(&rules, "Domain");
        rules[domain].checked = false;
        let url = rule_index(&rules, "URL");
        rules[url].checked = false;
        let original = " hxxp://EXAMPLE[.]org:80/index.html ";
        let result = analyze(original, &rules);
        let row = &result.omitted[0];
        assert_eq!(row.original, original);
        assert_eq!(row.host.as_deref(), Some("example.org"));
        assert_eq!(
            row.normalized.as_deref(),
            Some("http://EXAMPLE.org:80/index.html")
        );
        assert_eq!(row.reason.to_string(), "Category unchecked (URL, Domain)");
    }

    #[test]
    fn domain_preset_accepts_listed_tlds_and_rejects_file_extensions_by_regex() {
        let rules = defaults();
        let domain = rule_index(&rules, "Domain");
        let regex = &rules[domain].compiled;
        for (samples, matches) in [
            (
                [
                    "evil.com",
                    "evil.example.com",
                    "c2.xyz",
                    "test.onion",
                    "ПРИМЕР.РФ",
                    "xn--e1afmkfd.xn--p1ai.",
                ],
                true,
            ),
            (
                [
                    "svchost.exe",
                    "config_stealer.dll",
                    "run.ps1",
                    "shell.php",
                    "script.bat",
                    "archive.zip",
                ],
                false,
            ),
        ] {
            for sample in samples {
                assert_eq!(regex.test(sample).unwrap(), matches, "{sample}");
                assert_eq!(
                    analyze(sample, &rules).counts[domain],
                    usize::from(matches),
                    "{sample}"
                );
            }
        }
        assert_eq!(
            analyze("https://пример.рф/path", &rules).included[domain],
            ["xn--e1afmkfd.xn--p1ai"]
        );
    }

    #[test]
    fn overlapping_rules_match_independently_of_order_and_name() {
        let mut rules = defaults();
        let raw = rule_index(&rules, "Raw");
        enable(&mut rules[raw], true);
        let domain = rule_index(&rules, "Domain");
        // A custom Domain regex can intentionally overlap Process and Filename.
        let mut rule = rules[domain].compiled.rule.clone();
        rule.pattern = r"(?i)^sample\.(?:exe|dll)$".into();
        rules[domain] = selected(rule);
        let inputs = ["192.0.2.1", "sample.exe", "sample.dll"];
        let input = inputs.join("\n");
        for _ in 0..2 {
            let result = analyze(&input, &rules);
            for (category, expected) in [
                ("IPv4", &inputs[0..1]),
                ("Process", &inputs[1..2]),
                ("Filename", &inputs[2..3]),
                ("Domain", &inputs[1..]),
                ("Raw", inputs.as_slice()),
            ] {
                assert_eq!(result.included[rule_index(&rules, category)], expected);
            }
            assert_eq!(result.matched(), 3);
            assert!(result.omitted.is_empty());
            rules.reverse();
        }
    }

    #[test]
    fn a_checked_matching_rule_prevents_omission() {
        let mut rules = defaults();
        let ipv4 = rule_index(&rules, "IPv4");
        let raw = rule_index(&rules, "Raw");
        rules[ipv4].checked = false;
        enable(&mut rules[raw], true);
        let result = analyze("192.0.2.1\n?", &rules);
        assert!(result.included[ipv4].is_empty());
        assert_eq!(result.counts[ipv4], 1);
        assert_eq!(result.included[raw], ["192.0.2.1", "?"]);
        assert!(result.omitted.is_empty());

        rules[raw].checked = false;
        let result = analyze("192.0.2.1\n?\n192.0.2.1", &rules);
        assert_eq!(result.unchecked, 2);
        assert_eq!(
            result.omitted[0].reason.to_string(),
            "Category unchecked (IPv4, Raw)"
        );
        assert_eq!(
            result.omitted[1].reason.to_string(),
            "Category unchecked (Raw)"
        );
        assert_eq!(result.omitted[2].reason, Reason::DuplicateRemoved);
        enable(&mut rules[raw], false);
        assert_eq!(analyze("?", &rules).omitted[0].reason, Reason::Unrecognized);
    }

    #[test]
    fn hex_hashes_deduplicate_in_lowercase_without_changing_other_indicators() {
        let mut rules = defaults();
        let raw = rule_index(&rules, "Raw");
        enable(&mut rules[raw], true);
        for (category, len) in [("MD5", 32), ("SHA1", 40), ("SHA256", 64)] {
            let mixed = "aB09".repeat(len / 4);
            let lower = mixed.to_ascii_lowercase();
            let non_hex = format!("{}G", &mixed[..len - 1]);
            let result = analyze(&format!(" {mixed} \n{lower}\n{non_hex}"), &rules);
            assert_eq!(
                result.included[rule_index(&rules, category)],
                std::slice::from_ref(&lower)
            );
            assert_eq!(result.included[raw], [lower, non_hex]);
            assert_eq!(result.duplicates, 1);
            assert_eq!(result.refanged, 0);
            assert_eq!(result.omitted[0].reason, Reason::DuplicateRemoved);
        }
    }

    #[test]
    fn ip_regexes_validate_boundaries_and_standard_ipv6() {
        let rules = defaults();
        let v4 = &rules[1].compiled;
        for candidate in [
            "0.0.0.0",
            "255.255.255.255",
            "1.21.123.9",
            "1.01.2.3",
            "1.256.2.3",
        ] {
            assert_eq!(
                v4.test(candidate).unwrap(),
                candidate.parse::<std::net::Ipv4Addr>().is_ok(),
                "{candidate}"
            );
        }
        let v6 = &rules[2].compiled;
        for candidate in [
            "::",
            "::A",
            "A::",
            "2001:db8::1",
            "1:2:3:4:5:6:7:8",
            "1:2:3:4:5:6:7::",
            "::1:2:3:4:5:6:7",
            "::ffff:192.0.2.1",
            "1:2:3:4:5:6:192.0.2.1",
            "1::192.0.2.1",
            "1::2:3:4:5:192.0.2.1",
            "1:2:3:4:5:6:7:8:9",
            ":::",
            "1::2::3",
            ":1",
            "1:",
            ":192.0.2.1",
            "::ffff:256.0.2.1",
            "1:2:3:4:5:6::192.0.2.1",
        ] {
            assert_eq!(
                v6.test(candidate).unwrap(),
                candidate.parse::<std::net::Ipv6Addr>().is_ok(),
                "{candidate}"
            );
        }
    }
}
