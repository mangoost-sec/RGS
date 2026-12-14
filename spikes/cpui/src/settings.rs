use super::{Config, Entry, Icon, PathBuf, Rgs, Ui, config, warning};
use cpui::{FileDialog, FileDialogOutcome, TableColumn};
use rgs_core::{CompiledRule, MAX_RULES, Rule};

pub enum FileResult {
    Loaded(Config, Vec<CompiledRule>, PathBuf),
    Saved(Config, PathBuf),
    Error(String),
}
impl Rgs {
    pub fn dirty(&self) -> bool {
        !self.rules.iter().map(|r| &r.draft).eq(&self.saved.rules)
    }
    pub fn replace_rules(&mut self, rules: Vec<CompiledRule>) {
        self.rules = rules
            .into_iter()
            .map(|r| {
                self.next_id += 1;
                if let Some(e) = r.error() {
                    self.log.push(format!("{}: {e}", r.rule().display_name()));
                }
                Entry::new(self.next_id, r)
            })
            .collect();
        self.selected = (!self.rules.is_empty()).then_some(0);
        self.sample.clear();
        self.changed();
    }
    fn choose(&self, ui: &mut Ui, save: bool) {
        let mut picker = if save {
            FileDialog::save_file().file_name(config::FILE_NAME)
        } else {
            FileDialog::open_file()
        };
        if let Some(parent) = self.path.parent() {
            picker = picker.directory(parent);
        }
        ui.show_file_dialog(
            if save { "save" } else { "load" },
            picker.filter("TOML configuration", &["toml"]),
        );
    }
    fn save(&mut self, path: PathBuf) {
        if self.rules.iter().any(|e| !e.valid()) {
            self.file_error = Some("Check enabled rules before saving.".into());
            return;
        }
        let snapshot = Config {
            rules: self.rules.iter().map(|e| e.draft.clone()).collect(),
        };
        self.file = Some(std::thread::spawn(move || {
            match config::save(&snapshot, &path) {
                Ok(()) => FileResult::Saved(snapshot, path),
                Err(e) => FileResult::Error(format!(
                    "Could not save {}: {e}. Try Save As.",
                    path.display()
                )),
            }
        }));
    }
    pub fn poll_file(&mut self, ui: &mut Ui) {
        for (key, save) in [("load", false), ("save", true)] {
            match ui.file_dialog_outcome(key) {
                Some(FileDialogOutcome::Chosen([path, ..])) => {
                    let path = path.clone();
                    if save {
                        self.save(path);
                    } else {
                        self.file = Some(std::thread::spawn(move || match config::load(&path) {
                            Ok(c) => {
                                let rules = c.compile_rules();
                                FileResult::Loaded(c, rules, path)
                            }
                            Err(e) => {
                                FileResult::Error(format!("Could not load {}: {e}", path.display()))
                            }
                        }));
                    }
                }
                Some(FileDialogOutcome::Unavailable) => {
                    self.file_error = Some("File dialog unavailable".into())
                }
                _ => {}
            }
        }
        let Some(task) = self.file.take() else { return };
        if !task.is_finished() {
            self.file = Some(task);
            ui.request_repaint_after(std::time::Duration::from_millis(40));
            return;
        }
        let (snapshot, path, status) = match task
            .join()
            .unwrap_or_else(|_| FileResult::Error("Configuration task failed".into()))
        {
            FileResult::Loaded(c, rules, path) => {
                self.replace_rules(rules);
                (c, path, "Loaded")
            }
            FileResult::Saved(c, path) => (c, path, "Saved"),
            FileResult::Error(e) => {
                self.log.push(&e);
                self.file_error = Some(e);
                return;
            }
        };
        self.path = path;
        self.saved = snapshot;
        self.embedded = false;
        self.save_blocked = false;
        self.file_error = None;
        self.log.push(format!("{status} {}", self.path.display()));
        ui.toast(format!("{status} configuration")).success();
    }
    pub fn settings(&mut self, ui: &mut Ui) {
        if self.file.is_some() {
            ui.text("Configuration operation in progress…");
            return;
        }
        let invalid = self.rules.iter().any(|e| !e.valid());
        ui.row().w_fill().gap(6).children(|ui| {
            if ui.button("Load Config…").clicked() {
                if self.dirty() {
                    ui.open_dialog("load-confirm");
                } else {
                    self.choose(ui, false);
                }
            }
            if ui
                .button("Save Config")
                .primary()
                .disabled(self.save_blocked || invalid)
                .clicked()
            {
                self.save(self.path.clone());
                ui.request_repaint();
            }
            if ui.button("Save As…").disabled(invalid).clicked() {
                self.choose(ui, true);
            }
            if ui.button("Reset Defaults").ghost().clicked() {
                ui.open_dialog("reset");
            }
            ui.spacer();
            if ui
                .button("Add Rule")
                .icon(Icon::Plus)
                .disabled(self.rules.len() >= MAX_RULES)
                .clicked()
            {
                self.next_id += 1;
                self.selected = Some(self.rules.len());
                self.sample.clear();
                self.rules
                    .push(Entry::new(self.next_id, CompiledRule::new(Rule::draft())));
                self.changed();
            }
        });
        ui.row().w_fill().gap(8).children(|ui| {
            if self.dirty() {
                ui.badge("Unsaved changes").warning();
            }
            if self.embedded {
                ui.badge("Embedded defaults");
            }
            ui.text(self.path.display())
                .mono()
                .muted()
                .text_sm()
                .w_fill()
                .truncate()
                .tooltip(format!(
                    "Reopen: rgs-cpui.exe --config \"{}\"",
                    self.path.display()
                ));
        });
        if invalid {
            warning(
                ui,
                "Waiting for validation or invalid enabled rule. Fix or disable it before saving.",
            );
        }
        if ui
            .alert_dialog("load-confirm", "Discard unsaved rules on load?")
            .confirm("Choose file")
            .confirmed()
        {
            self.choose(ui, false);
        }
        if ui
            .alert_dialog("reset", "Replace rules with embedded defaults?")
            .description("No file will be changed until you save.")
            .confirm("Reset")
            .confirmed()
        {
            match Config::embedded() {
                Ok(c) => {
                    self.replace_rules(c.compile_rules());
                    self.embedded = true;
                    self.log.push("Reset to embedded defaults.");
                }
                Err(e) => self.file_error = Some(e.to_string()),
            }
        }
        let mut width = self.rules_width;
        ui.resizable(&mut width)
            .min(220)
            .min_rest(375)
            .first(|ui| self.rule_list(ui))
            .second(|ui| self.rule_editor(ui));
        self.rules_width = width;
    }
    fn rule_list(&mut self, ui: &mut Ui) {
        let columns = [
            TableColumn::new("#").w(42),
            TableColumn::new("Rule"),
            TableColumn::new("Enabled").w(78),
        ];
        let old = self.selected;
        let mut changed = false;
        ui.table(&columns, self.rules.len())
            .h_fill()
            .selected(&mut self.selected)
            .show(|row, i| {
                let e = &mut self.rules[i];
                row.text(i + 1).muted();
                let title = e.draft.display_name().to_owned();
                if e.valid() {
                    row.text(&title);
                } else {
                    row.text(format!("! {title}"));
                }
                row.cell(|ui| {
                    changed |= ui
                        .checkbox(&mut e.draft.enabled, "")
                        .aria_label(format!("Enable {title}"))
                        .changed();
                });
                row.tooltip(e.selected.compiled.error().unwrap_or(&e.draft.pattern));
            });
        if old != self.selected {
            self.sample.clear();
        }
        if changed {
            self.changed();
        }
    }
    fn rule_editor(&mut self, ui: &mut Ui) {
        let Some(mut i) = self.selected.filter(|&i| i < self.rules.len()) else {
            ui.text("Select a rule or add a new one.").muted();
            return;
        };
        ui.column().fill().pl(8).gap(8).children(|ui| {
            ui.row().w_fill().gap(6).children(|ui| {
                ui.heading("Rule editor");
                ui.spacer();
                for (delta, label, icon) in [
                    (-1isize, "Move up", Icon::ArrowUp),
                    (1, "Move down", Icon::ArrowDown),
                ] {
                    let dest = i
                        .checked_add_signed(delta)
                        .filter(|&n| n < self.rules.len());
                    if ui
                        .button(label)
                        .icon(icon)
                        .icon_only()
                        .tooltip(label)
                        .disabled(dest.is_none())
                        .clicked()
                        && let Some(n) = dest
                    {
                        self.rules.swap(i, n);
                        self.selected = Some(n);
                        i = n;
                        self.changed();
                    }
                }
                if ui.button("Delete").icon(Icon::Trash).ghost().clicked() {
                    ui.open_dialog("delete");
                }
            });
            if ui
                .alert_dialog(
                    "delete",
                    format!("Delete {}?", self.rules[i].draft.display_name()),
                )
                .confirm("Delete")
                .danger()
                .confirmed()
            {
                self.rules.remove(i);
                self.sample.clear();
                self.selected = i
                    .checked_sub(1)
                    .or_else(|| (!self.rules.is_empty()).then_some(0));
                self.changed();
                ui.request_repaint();
                return;
            }
            let e = &mut self.rules[i];
            let mut changed = false;
            ui.key(e.id, |ui| {
                ui.scroll().fill().gap(7).pr(6).children(|ui| {
                    ui.text("Name").font_medium();
                    changed |= ui
                        .text_input(&mut e.draft.name)
                        .aria_label("Name")
                        .changed();
                    ui.row().w_fill().gap(6).children(|ui| {
                        ui.text("Regex").font_medium();
                        ui.spacer();
                        if ui
                            .button("−")
                            .small()
                            .tooltip("Reduce regex height")
                            .clicked()
                        {
                            self.regex_height = (self.regex_height - 40.).max(70.);
                        }
                        if ui
                            .button("+")
                            .small()
                            .tooltip("Increase regex height")
                            .clicked()
                        {
                            self.regex_height = (self.regex_height + 40.).min(600.);
                        }
                    });
                    changed |= ui
                        .textarea(&mut e.draft.pattern)
                        .aria_label("Regex")
                        .mono()
                        .h(self.regex_height)
                        .changed();
                    if e.pending() {
                        ui.text("Validating…").muted();
                    } else if let Some(error) = e.selected.compiled.error() {
                        warning(ui, error);
                    } else {
                        ui.text("Valid rule").muted();
                    }
                    ui.row().w_fill().gap(8).children(|ui| {
                        ui.text_input(&mut self.sample)
                            .aria_label("Test Pattern")
                            .placeholder("Test Pattern")
                            .mono();
                        if !self.sample.is_empty() && !e.pending() {
                            match e.selected.compiled.test(&self.sample) {
                                Ok(true) => {
                                    ui.badge("Match").success();
                                }
                                Ok(false) => {
                                    ui.badge("No match");
                                }
                                Err(_) => {
                                    ui.badge("Check regex or sample").warning();
                                }
                            }
                        }
                    });
                    ui.separator();
                    for (name, fields, template) in [
                        (
                            "MaxPatrol SIEM",
                            &mut e.draft.mp_fields,
                            &mut e.draft.mp_template,
                        ),
                        ("KUMA", &mut e.draft.kuma_fields, &mut e.draft.kuma_template),
                    ] {
                        ui.text(name).font_semibold();
                        changed |= ui
                            .textarea(fields)
                            .aria_label(format!("{name} fields"))
                            .mono()
                            .multiline(2)
                            .placeholder("Fields, comma separated")
                            .changed();
                        changed |= ui
                            .text_input(template)
                            .aria_label(format!("{name} template"))
                            .mono()
                            .placeholder("Template")
                            .changed();
                    }
                })
            });
            if changed {
                self.changed();
            }
        });
    }
}
