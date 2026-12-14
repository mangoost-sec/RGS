use rgs_core::{CompiledRule, Config, Selection, Target, analyze};

#[test]
fn all_presets_in_configuration_order() {
    let mut config = Config::embedded().unwrap();
    // Give Raw its own sample without also duplicating every other indicator.
    let raw = config.rules.last_mut().unwrap();
    assert_eq!(raw.name, "Raw");
    raw.enabled = true;
    raw.pattern = "^unknown".into();
    let rules = config
        .rules
        .into_iter()
        .map(|r| Selection::new(CompiledRule::new(r), true))
        .collect::<Vec<_>>();
    for _ in 0..3 {
        let a = analyze(include_str!("fixtures/all.txt"), &rules, || false).unwrap();
        assert_eq!(a.counts, [1; 13]);
        assert!(a.omitted.is_empty());
        for (target, expected) in [
            (Target::MaxPatrol, include_str!("fixtures/mp.golden")),
            (Target::Kuma, include_str!("fixtures/kuma.golden")),
        ] {
            assert_eq!(
                a.render(target, || false).unwrap(),
                expected.replace("\r\n", "\n").strip_suffix('\n').unwrap()
            );
        }
    }
}
