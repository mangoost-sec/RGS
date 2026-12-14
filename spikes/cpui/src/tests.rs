use super::*;
use cpui::Key;
use cpui_test::{Harness, Role, Setup};
use std::time::{Duration, Instant};

fn make(width: i32, height: i32) -> Harness<Rgs> {
    let mut rgs = Rgs::new(["--config".into(), "nonexistent-fixture.toml".into()]).unwrap();
    rgs.file_error = None;
    Harness::with(Setup::new().size(width, height).theme(theme()), rgs)
}
fn finish(h: &mut Harness<Rgs>) {
    let start = Instant::now();
    while h.app.engine.busy() || h.app.file.is_some() {
        assert!(start.elapsed() < Duration::from_secs(12));
        std::thread::sleep(Duration::from_millis(10));
        h.frame();
    }
    h.frame();
}
fn capture(h: &Harness<Rgs>, name: &str) {
    if std::env::var_os("RGS_SCREENSHOTS").is_none() {
        return;
    }
    let image = h.snapshot();
    let mut enc = png::Encoder::new(
        std::fs::File::create(format!("target/{name}.png")).unwrap(),
        image.width,
        image.height,
    );
    enc.set_color(png::ColorType::Rgb);
    enc.write_header()
        .unwrap()
        .write_image_data(
            &image
                .pixels
                .iter()
                .flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8])
                .collect::<Vec<_>>(),
        )
        .unwrap();
}
#[test]
fn generate_both_targets_and_inspect_report() {
    let mut h = make(1250, 780);
    h.click(Role::MultilineTextInput, "IoC input");
    let input = "hxxps://example[.]org/a_b\n192[.]0[.]2[.]1\n192.0.2.1\nпример.рф\nC:\\Temp\\файл.exe\nnot an indicator";
    h.type_text(input);
    assert_eq!(h.app.input, input);
    h.click(Role::Button, "Generate");
    finish(&mut h);
    assert_eq!(h.app.analysis.raw, 6);
    assert_eq!(h.app.analysis.duplicates, 1);
    assert_eq!(h.app.analysis.unrecognized, 1);
    assert!(h.app.output.text.contains("пример.рф"));
    h.click(Role::Button, "Not Included / Unmatched (2)");
    h.frame();
    capture(&h, "generator");
    assert!(h.app.show_omitted);
    for (name, target) in [
        ("KUMA", Target::Kuma),
        ("MaxPatrol SIEM", Target::MaxPatrol),
    ] {
        h.click(Role::RadioButton, name);
        assert!(h.app.output.stale);
        h.click(Role::Button, "Generate");
        finish(&mut h);
        let rules = Config::embedded()
            .unwrap()
            .compile_rules()
            .into_iter()
            .map(|r| rgs_core::Selection::new(r, true))
            .collect::<Vec<_>>();
        let expected = rgs_core::analyze(input, &rules, || false)
            .unwrap()
            .render(target, || false)
            .unwrap();
        assert_eq!(expected, h.app.output.text);
        assert!(!h.app.output.stale);
    }
    h.click(Role::Tab, "Execution Log");
    h.frame();
    capture(&h, "log");
    assert!(h.app.log.text().contains("Generated"));
    h.click(Role::Button, "Clear Log");
    assert!(h.app.log.text().is_empty());
}
#[test]
fn edit_rule_save_and_reset() {
    let mut h = make(1250, 780);
    let dir = tempfile::tempdir().unwrap();
    h.app.path = dir.path().join("правила.toml");
    h.click(Role::Tab, "Configuration");
    finish(&mut h);
    capture(&h, "settings");
    h.click(Role::TextInput, "Test Pattern");
    h.type_text("https://пример.рф/");
    assert_eq!(h.app.sample, "https://пример.рф/");
    h.click(Role::TextInput, "Name");
    h.key(Key::SelectAll);
    h.type_text("Адрес");
    finish(&mut h);
    assert!(h.app.dirty());
    h.click(Role::Button, "Save Config");
    finish(&mut h);
    assert_eq!(config::load(&h.app.path).unwrap().rules[0].name, "Адрес");
    assert!(!h.app.dirty());
    h.click(Role::Button, "Add Rule");
    h.frame();
    assert_eq!(h.app.rules.len(), 14);
    h.click(Role::Button, "Reset Defaults");
    h.frame();
    h.click(Role::Button, "Reset");
    finish(&mut h);
    assert_eq!(h.app.rules[0].draft.name, "URL");
    assert_eq!(h.app.rules.len(), 13);
}
#[test]
fn input_editing_and_help_at_minimum_size() {
    let mut h = make(760, 520);
    h.click(Role::MultilineTextInput, "IoC input");
    h.type_text("пример.рф");
    h.key(Key::SelectAll);
    h.type_text("test");
    h.key(Key::Undo);
    assert_eq!(h.app.input, "пример.рф");
    h.click(Role::Button, "Generate");
    finish(&mut h);
    capture(&h, "minimum");
    h.click(Role::Button, "Help");
    h.frame();
    capture(&h, "help");
    h.click(Role::Button, "Закрыть");
    h.frame();
    h.click(Role::Button, "Help");
    h.frame();
    h.key(Key::Escape);
    h.frame();
    h.click(Role::Button, "Clear");
    finish(&mut h);
    assert!(h.app.input.is_empty());
    assert!(h.app.output.text.is_empty());
}
#[test]
fn large_batch_and_paged_edits() {
    let mut h = make(1250, 780);
    let input = (0..10000)
        .map(|i| format!("host{i}.example.org"))
        .collect::<Vec<_>>()
        .join("\n");
    h.click(Role::MultilineTextInput, "IoC input");
    let start = Instant::now();
    h.type_text(&input);
    assert_eq!(h.app.input, input);
    let paste = start.elapsed();
    h.click(Role::Button, "Generate");
    finish(&mut h);
    println!(
        "10k simulated input: {paste:?}, total through generation: {:?}",
        start.elapsed()
    );
    assert_eq!(h.app.analysis.raw, 10000);
    assert_eq!(h.app.output.text.len(), 3212228);
    h.click(Role::Button, "Next");
    h.frame();
    h.click(Role::MultilineTextInput, "Generated filter");
    h.key(Key::SelectAll);
    h.type_text("тест");
    assert!(h.app.output.text.contains("тест"));
    assert!(h.app.output.text.contains("host9999.example.org"));
}
#[test]
fn invalid_regex_and_unchecked_categories() {
    let mut h = make(1250, 780);
    h.click(Role::MultilineTextInput, "IoC input");
    h.type_text("example.org");
    h.click(Role::Button, "None");
    h.click(Role::Button, "Generate");
    finish(&mut h);
    assert_eq!(h.app.analysis.unchecked, 1);
    assert!(h.app.output.text.is_empty());
    h.click(Role::Button, "All");
    h.click(Role::Button, "Generate");
    finish(&mut h);
    let original = h.app.output.text.clone();
    assert!(original.contains("example.org"));
    h.click(Role::Tab, "Configuration");
    h.frame();
    h.click(Role::MultilineTextInput, "Regex");
    h.key(Key::SelectAll);
    h.type_text("[");
    finish(&mut h);
    assert!(!h.app.rules[0].valid());
    h.click(Role::Tab, "Generator");
    h.frame();
    h.click(Role::Button, "Generate");
    finish(&mut h);
    assert!(h.app.error.is_some());
    assert!(h.app.output.stale);
    assert_eq!(original, h.app.output.text);
}
