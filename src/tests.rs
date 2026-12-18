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

#[test]
fn validation_keeps_editor_in_place_and_drag_changes_height() {
    let mut h = make(1250, 780);
    h.click(Role::Tab, "Configuration");
    finish(&mut h);
    let field = |h: &Harness<Rgs>| h.get(Role::MultilineTextInput, "Regex").rect();
    let before = field(&h);
    h.click(Role::MultilineTextInput, "Regex");
    h.key(Key::SelectAll);
    h.type_text("[");
    h.frame();
    assert_eq!(field(&h).y, before.y);
    finish(&mut h);
    assert_eq!(field(&h).y, before.y);
    assert!(h.find(Role::Label, "! URL").is_none());
    assert!(!h.app.rules[0].valid());
    let x = before.x + before.w / 2.;
    let y = before.y + before.h + 5.;
    h.drag_at((x, y), (x, y + 40.));
    h.frame();
    assert!((field(&h).h - before.h - 40.).abs() < 1.);
}

#[test]
fn log_drag_copies_only_selected_text() {
    let mut h = make(1250, 780);
    h.app.log.clear();
    h.app.log.push("First log entry\nSecond log entry");
    h.click(Role::Tab, "Execution Log");
    h.frame();
    let text = h.app.log.text().to_owned();
    let rect = h.get(Role::Label, &text).rect();
    h.drag_at((rect.x + 1., rect.y + 6.), (rect.x + 50., rect.y + 6.));
    let copied = h.key(Key::Copy).clipboard.unwrap();
    assert!(!copied.is_empty() && copied.len() < text.len() && text.contains(&copied));
}

#[test]
fn rule_enablement_is_separate_from_generator_selection() {
    let mut h = make(1250, 780);
    finish(&mut h);
    h.click(Role::CheckBox, "Include URL");
    finish(&mut h);
    assert!(!h.app.rules[0].selected.checked);
    assert!(!h.app.dirty());
    h.click(Role::Tab, "Configuration");
    h.frame();
    h.click(Role::CheckBox, "Enable URL");
    finish(&mut h);
    assert!(!h.app.rules[0].draft.enabled);
    assert!(h.app.dirty());
    h.click(Role::Tab, "Generator");
    h.frame();
    assert!(h.find(Role::CheckBox, "Include URL").is_none());
}

#[test]
fn slash_error_prevents_save_until_fixed() {
    let mut h = make(1250, 780);
    let dir = tempfile::tempdir().unwrap();
    h.app.path = dir.path().join("rules.toml");
    h.click(Role::Tab, "Configuration");
    finish(&mut h);
    h.click(Role::MultilineTextInput, "Regex");
    h.key(Key::SelectAll);
    h.type_text(r"[\\/]");
    finish(&mut h);
    let message = h.app.rules[0].selected.compiled.error().unwrap();
    assert!(message.contains("Unescaped '/'") && h.find(Role::Label, message).is_some());
    h.click(Role::Button, "Save Config");
    finish(&mut h);
    assert!(!h.app.path.exists());
    h.click(Role::MultilineTextInput, "Regex");
    h.key(Key::SelectAll);
    h.type_text(r"[\\\/]");
    finish(&mut h);
    h.click(Role::Button, "Save Config");
    finish(&mut h);
    assert_eq!(
        config::load(&h.app.path).unwrap().rules[0].pattern,
        r"[\\\/]"
    );
}

#[test]
fn fill_template_and_clear_values() {
    let mut h = make(1250, 780);
    h.click(Role::Tab, "Templates");
    finish(&mut h);
    for (name, value) in [("host", "workstation.example"), ("account", "test-user")] {
        assert!(h.click(Role::Button, "Copy Query").clipboard.is_none());
        h.click(Role::TextInput, &format!("Value for {name}"));
        h.type_text(value);
        h.frame();
    }
    assert!(!h.app.dirty());
    capture(&h, "templates-fill");
    assert_eq!(
        h.click(Role::Button, "Copy Query").clipboard.as_deref(),
        Some("dst.host = \"workstation.example\" and subject.account.name = \"test-user\"")
    );
    h.click(Role::Button, "Clear Values");
    h.frame();
    assert!(h.click(Role::Button, "Copy Query").clipboard.is_none());
}

#[test]
fn edit_detect_and_persist_template_without_values() {
    let mut h = make(760, 520);
    let dir = tempfile::tempdir().unwrap();
    h.app.path = dir.path().join("template.toml");
    h.click(Role::Tab, "Templates");
    finish(&mut h);
    h.click(Role::Button, "New Template");
    h.frame();
    h.click(Role::MultilineTextInput, "Query template");
    h.key(Key::SelectAll);
    h.type_text("{{field}} = {{value:kuma}} AND day = '{{today}}'");
    h.frame();
    h.click(Role::Button, "Detect Fields");
    h.frame();
    assert!(h.app.dirty());
    for (name, value) in [("field", "SourceHost"), ("value", "private.example")] {
        h.click(Role::TextInput, &format!("Value for {name}"));
        h.type_text(value);
    }
    h.frame();
    capture(&h, "templates-edit");
    h.click(Role::Button, "Save Config");
    finish(&mut h);
    assert!(!h.app.dirty());
    let saved = config::load(&h.app.path).unwrap();
    assert_eq!(saved.templates.last().unwrap().fields, ["field", "value"]);
    assert!(
        !std::fs::read_to_string(&h.app.path)
            .unwrap()
            .contains("private.example")
    );
    h.click(Role::RadioButton, "Fill");
    h.frame();
    let copied = h.click(Role::Button, "Copy Query").clipboard.unwrap();
    assert!(copied.starts_with("SourceHost = 'private.example' AND day = '"));
}

#[test]
fn template_grip_resizes_in_both_modes_and_delete_stays_visible() {
    let mut h = make(1250, 780);
    h.click(Role::Tab, "Templates");
    finish(&mut h);
    let editor = |h: &Harness<Rgs>| h.get(Role::MultilineTextInput, "Query template").rect();
    for (mode, delta) in [("Fill", 60.), ("Edit", -40.)] {
        h.click(Role::RadioButton, mode);
        h.frame();
        assert!(h.find(Role::Button, "Delete").is_some());
        let before = editor(&h);
        let x = before.x + before.w / 2.;
        let y = before.y + before.h + 5.;
        h.drag_at((x, y), (x, y + delta));
        h.frame();
        assert!((editor(&h).h - before.h - delta).abs() < 1.);
        assert!(!h.app.dirty());
    }
    h.click(Role::RadioButton, "Fill");
    h.frame();
    h.click(Role::Button, "Delete");
    h.frame();
    assert!(!h.app.dirty());
    h.click(Role::Button, "Delete template");
    h.frame();
    assert!(h.app.dirty());
    h.app.templates = templates::Library::new(vec![]);
    h.frame();
    h.click(Role::Button, "Delete");
    h.frame();
    assert!(h.find(Role::Button, "Delete template").is_none());
    assert!(h.find(Role::Button, "New Template").is_some());
}
