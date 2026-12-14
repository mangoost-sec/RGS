use rgs_core::{CompiledRule, Config, Selection, Target, analyze};
fn run(template: &str, field: &str, value: &str) -> Result<String, String> {
    let mut rule = Config::embedded().unwrap().rules.pop().unwrap();
    rule.enabled = true;
    rule.kuma_template = template.into();
    rule.kuma_fields = field.into();
    analyze(
        value,
        &[Selection::new(CompiledRule::new(rule), true)],
        || false,
    )?
    .render(Target::Kuma, || false)
}
#[test]
fn reject_ambiguous_mappings() {
    for t in [
        "{field} = {val}",
        "{field} = '{val}",
        "{field} IN ('{list}')",
        "{field} = '{val}{unknown}'",
        "{field} = '{val}' OR x",
        "{field} = '{raw_val}' {list}",
    ] {
        assert!(run(t, "Raw", "a").is_err(), "{t}");
    }
    assert!(run("{field} = '{val}'", "x; y", "test").is_err());
    assert!(run("{field} = '{val}'", "Raw", "foo\x07bar").is_err());
}
#[test]
fn wildcard_context_depends_on_operator() {
    for (op, pattern, expected) in [
        ("LIKE", "{val}%", r"a\\_b\\%%"),
        ("ILIKE", "%{raw_val}", r"%a\\_b\\%"),
        ("=", "%{val}%", "%a_b%%"),
    ] {
        assert_eq!(
            run(&format!("{{field}} {op} '{pattern}'"), "Raw", "a_b%").unwrap(),
            format!("(\n  Raw {op} '{expected}'\n)")
        );
    }
}

#[test]
fn mixed_line_endings_bom_and_diagnostics() {
    let rules = Config::embedded()
        .unwrap()
        .rules
        .into_iter()
        .map(|rule| Selection::new(CompiledRule::new(rule), true))
        .collect::<Vec<_>>();
    let a = analyze(
        "\u{feff}1[.]2.3.4\r\n\r\n1.2.3.4\rexample.org,\r/tmp/a!\r",
        &rules,
        || false,
    )
    .unwrap();
    assert_eq!(
        (a.raw, a.blank, a.duplicates, a.covered(), a.unrecognized),
        (5, 1, 1, 2, 1)
    );
    assert_eq!(a.omitted.iter().map(|r| r.line).collect::<Vec<_>>(), [3, 4]);
    assert_eq!(a.warnings.len(), 2);
    assert!(
        a.render(Target::MaxPatrol, || false)
            .unwrap()
            .contains("/tmp/a!")
    );
    assert_eq!(a.covered() + a.omitted.len() + a.blank, a.raw);
}
#[test]
fn invalid_enabled_rule_blocks_even_without_matches() {
    for pattern in ["[".to_string(), "a".repeat(8193), "a{1000000}".into()] {
        let mut rule = Config::embedded().unwrap().rules.remove(0);
        rule.pattern = pattern;
        let mut compiled = CompiledRule::new(rule.clone());
        assert!(compiled.error().is_some());
        let a = analyze("unknown", &[Selection::new(compiled, false)], || false).unwrap();
        assert!(
            a.render(Target::Kuma, || false)
                .unwrap_err()
                .contains("Rule #1")
        );
        rule.enabled = false;
        compiled = CompiledRule::new(rule);
        assert!(
            analyze("unknown", &[Selection::new(compiled, true)], || false)
                .unwrap()
                .invalid
                .is_empty()
        );
    }
}
#[test]
fn reject_oversize_or_cancel_without_partial_output() {
    use rgs_core::{MAX_INPUT, MAX_LINE, MAX_RULES, Rule};
    for input in [
        "a".repeat(MAX_LINE + 1),
        "\n".repeat(50001),
        "\n".repeat(MAX_INPUT + 1),
    ] {
        assert!(analyze(&input, &[], || false).is_err());
    }
    assert!(analyze("a", &[], || true).is_err());
    assert!(
        analyze(
            "a",
            &vec![Selection::new(CompiledRule::new(Rule::draft()), false); MAX_RULES + 1],
            || false
        )
        .is_err()
    );
    let mut rule = Config::embedded().unwrap().rules.pop().unwrap();
    rule.enabled = true;
    rule.mp_fields = vec!["body"; 32].join(",");
    let values = (0..20)
        .map(|i| format!("{i:02}{}", "a".repeat(MAX_LINE - 2)))
        .collect::<Vec<_>>()
        .join("\n");
    let a = analyze(
        &values,
        &[Selection::new(CompiledRule::new(rule), true)],
        || false,
    )
    .unwrap();
    assert!(
        a.render(Target::MaxPatrol, || false)
            .unwrap_err()
            .contains("8 MiB")
    );
    assert!(a.render(Target::Kuma, || true).is_err());
}
#[test]
fn legacy_alias_is_quoted_and_expands_only_once() {
    assert_eq!(
        run("{field} = '{raw_val}'", "Raw", r"x\{field}").unwrap(),
        "(\n  Raw = 'x\\\\{field}'\n)"
    );
    assert_eq!(
        run("{field} = 'prefix {val}'", "Raw", r"a'b_%\z").unwrap(),
        "(\n  Raw = 'prefix a\\'b_%\\\\z'\n)"
    );
    assert_eq!(
        run("{field} = '{val}'", "Raw", "a\tb").unwrap(),
        "(\n  Raw = 'a\\tb'\n)"
    );
}
#[test]
fn legacy_snapshot_roundtrip_is_independent_of_files() {
    let empty: Config = toml::from_str("rules=[]").unwrap();
    assert!(empty.rules.is_empty());
    let original = Config::embedded().unwrap();
    let legacy = toml::to_string(&original)
        .unwrap()
        .replace("[[rules]]", "[[rules]]\nmulti_match=true");
    assert_eq!(toml::from_str::<Config>(&legacy).unwrap(), original);
    assert!(toml::from_str::<Config>("version=2\nrules=[]").is_err());
}
#[test]
fn embedded_rules_are_all_valid_in_both_dialects() {
    let config = Config::embedded().unwrap();
    for rule in config.compile_rules() {
        assert_eq!(rule.error(), None, "{}", rule.rule().name);
    }
}
