use rgs_core::{CompiledRule, Config, Selection, analyze};

fn compiled(pattern: &str) -> CompiledRule {
    let mut rule = Config::embedded().unwrap().rules.remove(0);
    rule.pattern = pattern.into();
    CompiledRule::new(rule)
}

#[test]
fn legacy_patterns_match_in_sample_and_analysis() {
    for (pattern, yes, no) in [
        (r"(?<=user:)\w+(?=@)", "user:Иван@", "other:Иван@"),
        (r"^(?!test)(\w+)\.\1$", "host.host", "test.test"),
        (r"^(?<part>\w+)-\k<part>$", "abc-abc", "abc-def"),
        (r"(?<!x)foo(?!bar)", "afoo", "xfoo"),
        (r"^(?>ab|a)b$", "abb", "ab"),
    ] {
        let rule = compiled(pattern);
        assert_eq!(rule.test(yes), Ok(true), "{pattern}");
        assert_eq!(rule.test(no), Ok(false), "{pattern}");
        let a = analyze(
            &format!("{yes}\n{no}"),
            &[Selection::new(rule, true)],
            || false,
        )
        .unwrap();
        assert_eq!(a.values().next().unwrap().1, [yes]);
    }
    assert!(compiled(r"(?<=a{1,3})b").error().is_some());
}

#[test]
fn excessive_backtracking_is_an_error_not_an_omission() {
    for pattern in [r"^(a+)+$", r"(*NO_START_OPT)(?=(?:a(?=a)){100}b)"] {
        let rule = compiled(pattern);
        let input = format!("{}!", "a".repeat(16_000));
        assert!(
            rule.test(&input).unwrap_err().contains("limit"),
            "{pattern}"
        );
        let err = analyze(&input, &[Selection::new(rule, false)], || false)
            .err()
            .unwrap();
        assert!(
            err.contains("Line 1, rule #1") && err.contains("limit"),
            "{err}"
        );
    }
}

#[test]
fn all_original_presets_including_unmodified_raw() {
    let rules = Config::embedded().unwrap().compile_rules();
    let samples: Vec<_> = include_str!("fixtures/all.txt").lines().collect();
    assert_eq!((rules.len(), samples.len()), (13, 13));
    for (i, rule) in rules.iter().enumerate() {
        for (j, sample) in samples.iter().enumerate() {
            assert_eq!(
                rule.test(sample),
                Ok(i == j || i == 12),
                "{}: {sample}",
                rule.rule().name
            );
        }
    }
}

#[test]
fn saved_domain_rules_keep_cyrillic_labels_and_custom_suffixes() {
    let mut config = Config::embedded().unwrap();
    let domain = &mut config.rules[11];
    let old = r"(?:[a-z0-9[\p{Cyrillic}&&\p{L}]](?:[a-z0-9\-[\p{Cyrillic}&&\p{L}]]{0,61}[a-z0-9[\p{Cyrillic}&&\p{L}]])?\.)+";
    domain.pattern = format!("(?ix)^\n{old}custom$");
    let saved = toml::to_string(&config).unwrap();
    let loaded: Config = toml::from_str(&saved).unwrap();
    let rules = loaded.compile_rules();
    let domain = &rules[11];
    assert_eq!(domain.test("ПРИМЕР-1.custom"), Ok(true));
    assert_eq!(domain.test("пример.рф"), Ok(false));
    assert_eq!(domain.test("пример-.custom"), Ok(false));
    assert_eq!(domain.test("҂.custom"), Ok(false)); // Cyrillic symbol, not a letter
}

#[test]
fn legacy_slash_delimiter_is_checked_before_compilation() {
    let original = r"^(?:[A-Za-z]:[\\/].*|\\\\[^\\/\s]+\\[^\\/]+(?:\\.*)?)$";
    for pattern in [original, r"[/]", r"a/b", r"/foo/i", r"\\\\/", r"\/a/b"] {
        let rule = compiled(pattern);
        let error = rule.error().unwrap();
        assert!(error.contains(r"Unescaped '/'"), "{pattern}: {error}");
        assert_eq!(rule.test("C:/file"), Err(error));
        let analysis = analyze("C:/file", &[Selection::new(rule, true)], || false).unwrap();
        assert!(
            analysis
                .render(rgs_core::Target::MaxPatrol, || false)
                .is_err()
        );
    }
    let fixed = original.replace('/', r"\/");
    let rule = compiled(&fixed);
    for path in [r"C:\dir\file", "C:/dir/file", r"\\server\share\file"] {
        assert_eq!(rule.test(path), Ok(true), "{path}");
    }
    assert_eq!(rule.test(r"\\server/share"), Ok(false));
    assert_eq!(compiled(r"^a\/b$").test("a/b"), Ok(true));
}
