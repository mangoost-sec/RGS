use rgs_core::templates::{QueryTemplate, TimeValues, examples, validate_templates};

const TIME: TimeValues<'static> = TimeValues {
    today: "2026-01-01",
    yesterday: "2025-12-31",
    now: "2026-01-01 01:23:45",
};
fn template(body: &str) -> QueryTemplate {
    QueryTemplate {
        name: "Example".into(),
        body: body.into(),
        fields: vec!["host".into()],
    }
}

#[test]
fn single_pass_repeated_variables_quotes_and_automatic_dates() {
    let t = template("{{host}}\n{{host:mp}} {{host:kuma}} {{today}} {{yesterday}} {{now}}");
    assert_eq!(t.detect_fields().unwrap(), ["host"]);
    let p = t.preview(&["{{today}}'\"".into()], &TIME).unwrap();
    assert_eq!(
        p.text,
        "{{today}}'\"\n\"{{today}}'\\\"\" '{{today}}\\'\"' 2026-01-01 2025-12-31 2026-01-01 01:23:45"
    );
    assert!(p.missing.is_empty());
    let p = t.preview(&[], &TIME).unwrap();
    assert_eq!(p.missing, ["host"]);
    assert!(p.text.contains("{{host:mp}}"));
}

#[test]
fn validation_and_limits() {
    validate_templates(&examples()).unwrap();
    let t = template("{{host}}");
    assert!(validate_templates(&[t.clone(), t]).is_err());
    for body in [
        "{{}}",
        "{{host",
        "}}",
        "{{host:other}}",
        "{{a b}}",
        "{{missing}}",
        "no variables",
    ] {
        assert!(template(body).validate().is_err(), "{body}");
    }
    let mut automatic = template("{{now}} ");
    automatic.fields.clear();
    assert_eq!(
        automatic.preview(&[], &TIME).unwrap().text,
        "2026-01-01 01:23:45 "
    );
    assert!(
        template(&"{{host}}".repeat(10))
            .preview(&["x".repeat(16384)], &TIME)
            .is_err()
    );
    let many = (0..33).map(|i| format!("{{{{f{i}}}}}")).collect::<String>();
    assert!(template(&many).detect_fields().is_err());
    assert_eq!(
        template("{{имя}} {{host}} {{имя:mp}}")
            .detect_fields()
            .unwrap(),
        ["имя", "host"]
    );
}

#[test]
fn built_in_ip_templates_also_load_in_legacy_configs() {
    let legacy: rgs_core::Config = toml::from_str("rules = []").unwrap();
    assert_eq!(
        legacy.templates,
        rgs_core::Config::embedded().unwrap().templates
    );
    let empty: rgs_core::Config = toml::from_str("rules = []\ntemplates = []").unwrap();
    assert!(empty.templates.is_empty());
    for (name, literal, count) in [
        ("ip2host - MP", "\"192.0.2.1\"", 8),
        ("ip2host - Kuma", "'192.0.2.1'", 6),
    ] {
        let t = legacy.templates.iter().find(|t| t.name == name).unwrap();
        assert_eq!(t.fields, ["IP"]);
        let p = t.preview(&["192.0.2.1".into()], &TIME).unwrap();
        assert!(p.missing.is_empty());
        assert_eq!(p.text.matches(literal).count(), count);
    }
}
