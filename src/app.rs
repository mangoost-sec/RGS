use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use eframe::egui::{self, FontData, FontDefinitions, FontFamily, Panel, ScrollArea, TextEdit, Ui};
use egui_extras::{Column, TableBuilder};

use crate::{
    config::{self, Config, Rule},
    generator::{self, Target},
    logger::Log,
    parser::{self, ActiveRule, Analysis},
};

const REGEX_MIN_HEIGHT: f32 = 72.0;
const REGEX_MAX_HEIGHT: f32 = 600.0;
const REGEX_RESIZE_ID: &str = "selected_regex_resize";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Generator,
    Configuration,
    Log,
}

pub struct App {
    tab: Tab,
    target: Target,
    input: String,
    output: String,
    last_generated: String,
    analysis: Analysis,
    analysis_dirty: bool,
    show_omitted: bool,
    generation_error: Option<String>,
    copied_until: Option<Instant>,
    rules: Vec<ActiveRule>,
    selected_rule: Option<usize>,
    reveal_selected_rule: bool,
    test_pattern: String,
    regex_height: f32,
    saved_config: Config,
    config_path: PathBuf,
    save_blocked: bool,
    config_error: Option<String>,
    log: Log,
}

impl App {
    pub fn new(ctx: &egui::Context) -> Self {
        Self::with_args(ctx, std::env::args_os().skip(1))
    }

    fn with_args(ctx: &egui::Context, args: impl IntoIterator<Item = std::ffi::OsString>) -> Self {
        install_fonts(ctx);
        let mut log = Log::default();
        let mut config_error = None;
        let mut save_blocked = false;
        let config_path = config::startup_path(args).unwrap_or_else(|error| {
            log.push(&error);
            config_error = Some(error.to_string());
            config::startup_path([]).unwrap_or_else(|_| PathBuf::from(config::FILE_NAME))
        });
        let saved_config = match Config::load(&config_path) {
            Ok(config) => {
                log.push(format!("Loaded configuration: {}", config_path.display()));
                config
            }
            Err(error) => {
                let missing = error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound);
                if missing {
                    log.push(format!(
                        "Configuration not found: {}",
                        config_path.display()
                    ));
                } else {
                    let message = format!("Could not load {}: {error}", config_path.display());
                    log.push(&message);
                    config_error = Some(format!(
                        "{message} Use Save As to save the embedded defaults."
                    ));
                    save_blocked = true;
                }
                log.push("Using embedded defaults.");
                Config::embedded()
            }
        };
        let rules = compile_rules(&saved_config, &mut log);
        Self {
            tab: Tab::Generator,
            target: Target::MaxPatrol,
            input: String::new(),
            output: String::new(),
            last_generated: String::new(),
            analysis: Analysis::default(),
            analysis_dirty: true,
            show_omitted: false,
            generation_error: None,
            copied_until: None,
            rules,
            selected_rule: None,
            reveal_selected_rule: false,
            test_pattern: String::new(),
            regex_height: 172.0,
            saved_config,
            config_path,
            save_blocked,
            config_error,
            log,
        }
    }

    fn refresh_analysis(&mut self) {
        if self.analysis_dirty {
            self.analysis = parser::analyze(&self.input, &self.rules);
            self.analysis_dirty = false;
        }
    }

    fn generate(&mut self) {
        self.refresh_analysis();
        let result = generator::generate(self.target, &self.rules, &self.analysis);
        let analysis = &self.analysis;
        let breakdown = self
            .rules
            .iter()
            .zip(&analysis.counts)
            .filter(|(entry, _)| entry.rule.enabled)
            .map(|(entry, count)| format!("{}: {count}", entry.rule.display_name()))
            .collect::<Vec<_>>()
            .join(", ");
        self.log.push(format!(
            "{} {} — {} raw, {} blank, {} duplicate, {} refanged, {} matched, {} omitted ({} unchecked, {} unrecognized).{}",
            if result.is_ok() { "Generated" } else { "Generation failed for" },
            self.target, analysis.raw, analysis.blank, analysis.duplicates, analysis.refanged,
            analysis.matched(), analysis.omitted.len(), analysis.unchecked, analysis.unrecognized,
            if breakdown.is_empty() { String::new() } else { format!(" Matches: {breakdown}") },
        ));
        match result {
            Ok(output) => {
                self.output = output;
                self.last_generated.clone_from(&self.output);
                self.generation_error = None;
                self.copied_until = None;
            }
            Err(error) => {
                self.log.push(&error);
                self.generation_error = Some(error);
            }
        }
    }

    fn set_enabled_checks(&mut self, checked: bool) {
        for entry in &mut self.rules {
            if entry.rule.enabled && entry.checked != checked {
                entry.checked = checked;
                self.analysis_dirty = true;
            }
        }
    }

    fn generator_ui(&mut self, ui: &mut Ui) {
        self.refresh_analysis();
        Panel::top("generator_tools").show_inside(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.target, Target::MaxPatrol, "MaxPatrol SIEM");
                ui.selectable_value(&mut self.target, Target::Kuma, "KUMA");
                ui.separator();
                if ui
                    .add(egui::Button::new("Generate").fill(ui.visuals().selection.bg_fill))
                    .clicked()
                {
                    self.generate();
                }
                let copied = self
                    .copied_until
                    .is_some_and(|until| Instant::now() < until);
                if ui
                    .add_enabled(
                        !self.output.is_empty(),
                        egui::Button::new(if copied { "Copied" } else { "Copy" }),
                    )
                    .clicked()
                {
                    ui.ctx().copy_text(self.output.clone());
                    self.copied_until = Some(Instant::now() + Duration::from_secs(2));
                    ui.ctx().request_repaint_after(Duration::from_secs(2));
                }
                if ui
                    .add_enabled(
                        !self.input.is_empty()
                            || !self.output.is_empty()
                            || !self.last_generated.is_empty(),
                        egui::Button::new("Clear"),
                    )
                    .on_hover_text("Clear input and generated filter")
                    .clicked()
                {
                    self.input.clear();
                    self.output.clear();
                    self.last_generated.clear();
                    self.generation_error = None;
                    self.copied_until = None;
                    self.analysis_dirty = true;
                }
            });
            if let Some(error) = &self.generation_error {
                ui.colored_label(ui.visuals().error_fg_color, error);
            }
            ui.separator();
            self.refresh_analysis();
            ScrollArea::vertical()
                .id_salt("rule_checks")
                .max_height(90.0)
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                        if ui
                            .button("All")
                            .on_hover_text("Check all enabled rules")
                            .clicked()
                        {
                            self.set_enabled_checks(true);
                        }
                        if ui
                            .button("None")
                            .on_hover_text("Uncheck all enabled rules")
                            .clicked()
                        {
                            self.set_enabled_checks(false);
                        }
                        for (entry, count) in self.rules.iter_mut().zip(&self.analysis.counts) {
                            if entry.rule.enabled {
                                let full_name = entry.rule.display_name();
                                let label = rule_filter_label(full_name, *count);
                                let tooltip = match &entry.regex {
                                    Ok(_) => full_name.into(),
                                    Err(error) => format!("{full_name}\n{error}"),
                                };
                                self.analysis_dirty |= ui
                                    .checkbox(&mut entry.checked, label)
                                    .on_hover_text(tooltip)
                                    .changed();
                            }
                        }
                    });
                });
        });
        self.refresh_analysis();
        self.diagnostics_panel(ui);
        let available_width = ui.available_width();
        Panel::left("ioc_pane")
            .resizable(true)
            .default_size(available_width * 0.46)
            .size_range(190.0..=(available_width - 190.0).max(190.0))
            .show_inside(ui, |ui| {
                Panel::bottom("input_footer")
                    .show_separator_line(false)
                    .show_inside(ui, |ui| {
                        ui.small(format!(
                            "{} raw · {} unique normalized · {} matched",
                            self.analysis.raw,
                            self.analysis.unique(),
                            self.analysis.matched()
                        ));
                    });
                ui.strong("IoC Input");
                if editor(ui, "ioc_editor", &mut self.input, "One artifact per line") {
                    self.analysis_dirty = true;
                    ui.ctx().request_repaint();
                }
            });
        egui::CentralPanel::default().show_inside(ui, |ui| {
            ui.horizontal(|ui| {
                ui.strong("Generated SIEM Filter");
                if self.output != self.last_generated {
                    ui.weak("Manually edited");
                }
            });
            if editor(ui, "output_editor", &mut self.output, "") {
                self.copied_until = None;
            }
        });
    }

    fn diagnostics_panel(&mut self, ui: &mut Ui) {
        let expanded = self.show_omitted;
        let panel = if expanded {
            Panel::bottom("diagnostics_expanded")
                .resizable(true)
                .default_size(184.0)
                .size_range(96.0..=(ui.available_height() - 112.0).max(96.0))
        } else {
            Panel::bottom("diagnostics_collapsed").exact_size(32.0)
        };
        panel.show_inside(ui, |ui| {
            ui.take_available_space();
            ui.horizontal(|ui| {
                let label = format!(
                    "{} Not Included / Unmatched ({})",
                    if expanded { "▾" } else { "▸" },
                    self.analysis.omitted.len()
                );
                if ui
                    .button(label)
                    .on_hover_text("Live preview for the current input and categories.")
                    .clicked()
                {
                    self.show_omitted = !expanded;
                    ui.ctx().request_repaint();
                }
                if ui
                    .add_enabled(
                        !self.analysis.omitted.is_empty(),
                        egui::Button::new("Copy List"),
                    )
                    .on_hover_text("Copy original omitted lines in input order")
                    .clicked()
                {
                    ui.ctx().copy_text(
                        self.analysis
                            .omitted
                            .iter()
                            .map(|row| row.original.as_str())
                            .collect::<Vec<_>>()
                            .join("\n"),
                    );
                }
            });
            if expanded {
                self.omissions(ui);
            }
        });
    }

    fn omissions(&self, ui: &mut Ui) {
        let line_width = 42.0;
        let text_width =
            (ui.available_width() - line_width - ui.spacing().item_spacing.x * 3.0 - 10.0)
                .max(420.0);
        let body_height = (ui.available_height() - 36.0).max(0.0);
        ScrollArea::horizontal()
            .id_salt("diagnostic_columns")
            .show(ui, |ui| {
                TableBuilder::new(ui)
                    .id_salt("omitted_rows")
                    .striped(true)
                    .resizable(true)
                    .min_scrolled_height(0.0)
                    .max_scroll_height(body_height)
                    .column(Column::exact(line_width))
                    .columns(
                        Column::initial(text_width * 0.32).at_least(90.0).clip(true),
                        2,
                    )
                    .column(
                        Column::initial(text_width * 0.36)
                            .at_least(145.0)
                            .clip(true),
                    )
                    .header(20.0, |mut row| {
                        for heading in ["Line", "Original", "Normalized", "Reason"] {
                            row.col(|ui| {
                                ui.strong(heading);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(21.0, self.analysis.omitted.len(), |mut row| {
                            let omitted = &self.analysis.omitted[row.index()];
                            row.col(|ui| {
                                ui.label(omitted.line.to_string());
                            });
                            for text in [
                                omitted.original.as_str(),
                                omitted.normalized.as_deref().unwrap_or(""),
                            ] {
                                row.col(|ui| {
                                    ui.add(
                                        egui::Label::new(egui::RichText::new(text).monospace())
                                            .truncate(),
                                    )
                                    .on_hover_text(text);
                                });
                            }
                            row.col(|ui| rule_preview(ui, &omitted.reason.to_string()));
                        });
                    });
            });
    }

    fn load_config(&mut self, path: PathBuf) {
        match Config::load(&path) {
            Ok(config) => {
                self.log
                    .push(format!("Loaded configuration: {}", path.display()));
                self.rules = compile_rules(&config, &mut self.log);
                self.select_rule(None);
                self.saved_config = config;
                self.config_path = path;
                self.analysis_dirty = true;
                self.config_error = None;
                self.save_blocked = false;
            }
            Err(error) => {
                self.report_config_error(format!("Could not load {}: {error}", path.display()))
            }
        }
    }

    fn save_config(&mut self, path: PathBuf) {
        let config = Config {
            rules: self.rules.iter().map(|entry| entry.rule.clone()).collect(),
        };
        match config.save(&path) {
            Ok(()) => {
                self.log
                    .push(format!("Saved configuration: {}", path.display()));
                self.saved_config = config;
                self.config_path = path;
                self.config_error = None;
                self.save_blocked = false;
            }
            Err(error) => {
                self.report_config_error(format!("Could not save {}: {error}", path.display()))
            }
        }
    }

    fn report_config_error(&mut self, error: String) {
        self.log.push(&error);
        self.config_error = Some(error);
    }

    fn config_modified(&self) -> bool {
        !self
            .rules
            .iter()
            .map(|entry| &entry.rule)
            .eq(&self.saved_config.rules)
    }

    fn confirm_discard(&self, action: &str) -> bool {
        !self.config_modified()
            || rfd::MessageDialog::new()
                .set_title("Unsaved configuration")
                .set_description(format!(
                    "{action} will discard unsaved rule changes. Continue?"
                ))
                .set_level(rfd::MessageLevel::Warning)
                .set_buttons(rfd::MessageButtons::OkCancel)
                .show()
                == rfd::MessageDialogResult::Ok
    }

    fn configuration_ui(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.label("Config:");
            let path = self.config_path.display().to_string();
            ui.add(egui::Label::new(&path).truncate())
                .on_hover_text(path);
            if self.config_modified() {
                ui.weak("Unsaved changes");
            }
        });
        ui.horizontal_wrapped(|ui| {
            if ui.button("Load Config...").clicked()
                && let Some(path) = config_dialog(&self.config_path).pick_file()
                && self.confirm_discard("Loading a config")
            {
                self.load_config(path);
            }
            if ui
                .add_enabled(!self.save_blocked, egui::Button::new("Save Config"))
                .clicked()
            {
                self.save_config(self.config_path.clone());
            }
            if ui.button("Save As...").clicked()
                && let Some(path) = config_dialog(&self.config_path)
                    .set_file_name(config::FILE_NAME)
                    .save_file()
            {
                self.save_config(path);
            }
            if ui.button("Reset Defaults").clicked() && self.confirm_discard("Resetting defaults") {
                self.rules = compile_rules(&Config::embedded(), &mut self.log);
                self.select_rule(None);
                self.analysis_dirty = true;
                self.log.push("Reset rules to embedded defaults.");
            }
            if ui.button("+ Add Rule").clicked() {
                self.rules.push(ActiveRule::new(Rule::draft()));
                self.select_rule(Some(self.rules.len() - 1));
                self.analysis_dirty = true;
            }
        });
        if let Some(error) = &self.config_error {
            ui.colored_label(ui.visuals().error_fg_color, error);
        }
        ui.small(r#"{field}: current field · {val}: single value (write your own quotes, e.g. "{val}") · {list}: quoted list"#);
        ui.separator();
        let available_height = ui.available_height();
        let has_editor = self.selected_rule.is_some();
        let panel = if has_editor {
            Panel::top("configuration_splitter")
                .resizable(true)
                .default_size((available_height * 0.34).clamp(88.0, 235.0))
                .size_range(88.0..=(available_height - 125.0).max(88.0))
        } else {
            Panel::top("configuration_unsplit").exact_size((available_height - 27.0).max(0.0))
        };
        panel.frame(egui::Frame::NONE).show_inside(ui, |ui| {
            ui.take_available_space();
            // Share column widths and scroll state whether or not the editor is open.
            ui.scope_builder(
                egui::UiBuilder::new().id(egui::Id::new("configuration_rule_table")),
                |ui| self.rules_table(ui),
            );
        });
        if has_editor && let Some(index) = self.selected_rule {
            ui.add_space(6.0);
            self.selected_rule_editor(ui, index);
        } else {
            ui.weak("Select a rule to edit its pattern and field mappings.");
        }
    }

    fn select_rule(&mut self, index: Option<usize>) {
        if self.selected_rule != index {
            self.selected_rule = index;
            self.reveal_selected_rule = index.is_some();
            self.test_pattern.clear();
        }
    }

    fn rules_table(&mut self, ui: &mut Ui) {
        enum Action {
            Move(usize, usize),
            Delete(usize),
        }
        let mut action = None;
        let mut clicked_rule = None;
        let total = self.rules.len();
        let body_height = (ui.available_height() - 39.0).max(0.0);
        let reveal = std::mem::take(&mut self.reveal_selected_rule);
        ScrollArea::horizontal()
            .id_salt("config_columns")
            .show(ui, |ui| {
                ui.set_min_width(1050.0);
                let mut table = TableBuilder::new(ui)
                    .id_salt("configuration_rules")
                    .resizable(true)
                    .striped(true)
                    .sense(egui::Sense::click())
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .min_scrolled_height(0.0)
                    .max_scroll_height(body_height)
                    .column(Column::exact(82.0))
                    .column(Column::exact(56.0))
                    .column(Column::exact(43.0))
                    .column(Column::initial(119.0).at_least(62.0).clip(true))
                    .column(Column::initial(132.0).at_least(68.0).clip(true))
                    .columns(Column::initial(114.0).at_least(82.0).clip(true), 4)
                    .column(Column::exact(54.0));
                if reveal && let Some(index) = self.selected_rule {
                    table = table.scroll_to_row(index, None).animate_scrolling(false);
                }
                table
                    .header(23.0, |mut row| {
                        for name in [
                            "Priority",
                            "Enabled",
                            "Multi",
                            "Name",
                            "Regex",
                            "MP Fields",
                            "MP Template",
                            "KUMA Fields",
                            "KUMA Template",
                            "Actions",
                        ] {
                            row.col(|ui| {
                                ui.add(
                                    egui::Label::new(egui::RichText::new(name).strong()).truncate(),
                                );
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(23.0, total, |mut row| {
                            let index = row.index();
                            row.set_selected(self.selected_rule == Some(index));
                            let entry = &mut self.rules[index];
                            row.col(|ui| {
                                if ui
                                    .add_enabled(index > 0, egui::Button::new("↑"))
                                    .on_hover_text("Move up")
                                    .clicked()
                                {
                                    action = Some(Action::Move(index, index - 1));
                                }
                                if ui
                                    .add_enabled(index + 1 < total, egui::Button::new("↓"))
                                    .on_hover_text("Move down")
                                    .clicked()
                                {
                                    action = Some(Action::Move(index, index + 1));
                                }
                                ui.label((index + 1).to_string());
                            });
                            row.col(|ui| {
                                self.analysis_dirty |= ui
                                    .add(egui::Checkbox::without_text(&mut entry.rule.enabled))
                                    .on_hover_text("Enable this rule")
                                    .changed();
                            });
                            row.col(|ui| {
                                self.analysis_dirty |= ui
                                    .add(egui::Checkbox::without_text(&mut entry.rule.multi_match))
                                    .on_hover_text("Match independently of other rules")
                                    .changed();
                            });
                            row.col(|ui| rule_preview(ui, entry.rule.display_name()));
                            row.col(|ui| match &entry.regex {
                                Ok(_) => rule_preview(ui, &entry.rule.pattern),
                                Err(error) => {
                                    ui.colored_label(ui.visuals().error_fg_color, "Invalid regex")
                                        .on_hover_text(error);
                                }
                            });
                            for value in [
                                &entry.rule.mp_fields,
                                &entry.rule.mp_template,
                                &entry.rule.kuma_fields,
                                &entry.rule.kuma_template,
                            ] {
                                row.col(|ui| rule_preview(ui, value));
                            }
                            row.col(|ui| {
                                if ui.button("Delete").clicked() {
                                    action = Some(Action::Delete(index));
                                }
                            });
                            if row.response().clicked() {
                                clicked_rule = Some(index);
                            }
                        });
                    });
            });
        if let Some(index) = clicked_rule {
            self.select_rule(Some(index));
            ui.ctx().request_repaint();
        }
        if let Some(action) = action {
            match action {
                Action::Move(from, to) => {
                    self.rules.swap(from, to);
                    if let Some(selected) = &mut self.selected_rule {
                        if *selected == from {
                            *selected = to;
                            self.reveal_selected_rule = true;
                        } else if *selected == to {
                            *selected = from;
                            self.reveal_selected_rule = true;
                        }
                    }
                }
                Action::Delete(index) => {
                    self.rules.remove(index);
                    if self.selected_rule == Some(index) {
                        self.select_rule(None);
                    } else if let Some(selected) = &mut self.selected_rule
                        && *selected > index
                    {
                        *selected -= 1;
                    }
                }
            }
            ui.memory_mut(|mem| {
                if let Some(focused) = mem.focused() {
                    mem.surrender_focus(focused);
                }
            });
            self.analysis_dirty = true;
            ui.ctx().request_repaint();
        }
    }

    fn selected_rule_editor(&mut self, ui: &mut Ui, index: usize) {
        let entry = &mut self.rules[index];
        let close = ui
            .horizontal(|ui| {
                ui.strong(format!("Selected Rule Editor · #{}", index + 1));
                ui.separator();
                self.analysis_dirty |= ui.checkbox(&mut entry.rule.enabled, "Enabled").changed();
                self.analysis_dirty |= ui
                    .checkbox(&mut entry.rule.multi_match, "Multi")
                    .on_hover_text("Match independently of other rules")
                    .changed();
                ui.button("Close").clicked()
            })
            .inner;
        if close {
            self.select_rule(None);
            ui.ctx().request_repaint();
            return;
        }
        ui.push_id(("selected_rule", index), |ui| {
            ScrollArea::vertical()
                .id_salt("rule_editor_fields")
                .min_scrolled_height(0.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    self.analysis_dirty |= field_editor(ui, "Name", &mut entry.rule.name);
                    field_editor(ui, "Test Pattern", &mut self.test_pattern);
                    ui.small(match &entry.regex {
                        Err(_) => "Fix the regex to test a sample.",
                        Ok(_) if self.test_pattern.is_empty() => {
                            "Enter a sample to test it against the regex as typed."
                        }
                        Ok(regex) if regex.is_match(&self.test_pattern) => "Match",
                        Ok(_) => "No match",
                    });
                    let caption = ui
                        .horizontal(|ui| {
                            let caption = ui.label("Regex");
                            ui.separator();
                            match &entry.regex {
                                Ok(_) => {
                                    ui.small("Regex is valid");
                                }
                                Err(error) => {
                                    ui.colored_label(
                                        ui.visuals().error_fg_color,
                                        "Invalid regex — hover for details",
                                    )
                                    .on_hover_text(error);
                                }
                            }
                            caption.id
                        })
                        .inner;
                    let changed = ScrollArea::vertical()
                        .id_salt("regex_scroll")
                        .min_scrolled_height(0.0)
                        .max_height(self.regex_height)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.add(
                                TextEdit::multiline(&mut entry.rule.pattern)
                                    .code_editor()
                                    .min_size(egui::vec2(0.0, self.regex_height))
                                    .desired_width(ui.available_width()),
                            )
                            .labelled_by(caption)
                            .changed()
                        })
                        .inner;
                    regex_resize_handle(ui, &mut self.regex_height);
                    if changed {
                        entry.recompile();
                        self.analysis_dirty = true;
                        // The table preview was drawn before the editor.
                        ui.ctx().request_repaint();
                        if let Err(error) = &entry.regex {
                            log_regex_error(&mut self.log, index, entry.rule.display_name(), error);
                        }
                    }
                    ui.separator();
                    wrapped_field_editor(ui, "MP Fields", &mut entry.rule.mp_fields);
                    wrapped_field_editor(ui, "MP Template", &mut entry.rule.mp_template);
                    wrapped_field_editor(ui, "KUMA Fields", &mut entry.rule.kuma_fields);
                    wrapped_field_editor(ui, "KUMA Template", &mut entry.rule.kuma_template);
                });
        });
    }

    fn log_ui(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            if ui.button("Clear Log").clicked() {
                self.log.clear();
            }
            if ui.button("Copy Log").clicked() {
                ui.ctx().copy_text(self.log.text().to_owned());
            }
        });
        ui.separator();
        ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
            ui.add(
                TextEdit::multiline(&mut self.log.text())
                    .code_editor()
                    .desired_width(f32::INFINITY),
            );
        });
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        Panel::top("navigation").show_inside(ui, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Generator, "Generator");
                ui.selectable_value(&mut self.tab, Tab::Configuration, "Configuration");
                ui.selectable_value(&mut self.tab, Tab::Log, "Execution Log");
            });
        });
        match self.tab {
            Tab::Generator => self.generator_ui(ui),
            Tab::Configuration | Tab::Log => {
                egui::CentralPanel::default().show_inside(ui, |ui| match self.tab {
                    Tab::Configuration => self.configuration_ui(ui),
                    Tab::Log => self.log_ui(ui),
                    Tab::Generator => unreachable!(),
                });
            }
        }
    }
}

fn editor(ui: &mut Ui, id: &str, text: &mut String, hint: &str) -> bool {
    let rows = (ui.available_height() / ui.text_style_height(&egui::TextStyle::Monospace))
        .floor()
        .max(1.0) as usize;
    ScrollArea::vertical()
        .id_salt(id)
        .show(ui, |ui| {
            ui.add(
                TextEdit::multiline(text)
                    .code_editor()
                    .hint_text(hint)
                    .desired_rows(rows.saturating_sub(1))
                    .desired_width(f32::INFINITY),
            )
            .changed()
        })
        .inner
}

fn regex_resize_handle(ui: &mut Ui, height: &mut f32) {
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 9.0), egui::Sense::hover());
    let response = ui
        .interact(rect, egui::Id::new(REGEX_RESIZE_ID), egui::Sense::drag())
        .on_hover_and_drag_cursor(egui::CursorIcon::ResizeVertical)
        .on_hover_text("Drag to resize the regex editor");
    let dragging = response.dragged();
    if dragging {
        *height = (*height + response.drag_delta().y).clamp(REGEX_MIN_HEIGHT, REGEX_MAX_HEIGHT);
        ui.ctx().request_repaint();
    }
    let color = if response.hovered() || dragging {
        ui.visuals().selection.stroke.color
    } else {
        ui.visuals().widgets.noninteractive.bg_stroke.color
    };
    ui.painter().hline(
        rect.x_range(),
        rect.center().y,
        egui::Stroke::new(1.0, color),
    );
    let center = rect.center();
    ui.painter().hline(
        center.x - 18.0..=center.x + 18.0,
        center.y,
        egui::Stroke::new(3.0, color),
    );
}

fn rule_filter_label(name: &str, count: usize) -> String {
    let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = name.chars();
    let short: String = chars.by_ref().take(24).collect();
    let suffix = if chars.next().is_some() { "..." } else { "" };
    format!("{short}{suffix} ({count})")
}

fn rule_preview(ui: &mut Ui, value: &str) {
    let first_line = value.split(['\r', '\n']).next().unwrap_or_default();
    ui.add(egui::Label::new(first_line).truncate().selectable(false))
        .on_hover_text(value);
}

fn field_editor(ui: &mut Ui, label: &str, value: &mut String) -> bool {
    let caption = ui.label(label);
    ui.add(TextEdit::singleline(value).desired_width(f32::INFINITY))
        .labelled_by(caption.id)
        .changed()
}

fn wrapped_field_editor(ui: &mut Ui, label: &str, value: &mut String) {
    let caption = ui.label(label);
    ui.add(
        TextEdit::multiline(value)
            .desired_rows(2)
            .desired_width(ui.available_width()),
    )
    .labelled_by(caption.id);
}

fn compile_rules(config: &Config, log: &mut Log) -> Vec<ActiveRule> {
    config
        .rules
        .iter()
        .cloned()
        .enumerate()
        .map(|(index, rule)| {
            let entry = ActiveRule::new(rule);
            if let Err(error) = &entry.regex {
                log_regex_error(log, index, entry.rule.display_name(), error);
            }
            entry
        })
        .collect()
}

fn log_regex_error(log: &mut Log, index: usize, name: &str, error: &str) {
    log.push(format!("Rule #{} ({name}): {error}", index + 1));
}

fn config_dialog(path: &Path) -> rfd::FileDialog {
    let dialog = rfd::FileDialog::new().add_filter("TOML configuration", &["toml"]);
    match path.parent() {
        Some(parent) => dialog.set_directory(parent),
        None => dialog,
    }
}

fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let font_dir = std::env::var_os("SystemRoot").map_or_else(
        || PathBuf::from(r"C:\Windows\Fonts"),
        |path| PathBuf::from(path).join("Fonts"),
    );
    for (name, filename, family) in [
        ("consolas", "consola.ttf", FontFamily::Monospace),
        ("segoe-ui", "segoeui.ttf", FontFamily::Proportional),
        ("segoe-symbol", "seguisym.ttf", FontFamily::Proportional),
    ] {
        if let Ok(data) = std::fs::read(font_dir.join(filename)) {
            fonts
                .font_data
                .insert(name.into(), FontData::from_owned(data).into());
            for target in [FontFamily::Monospace, FontFamily::Proportional] {
                let fallbacks = fonts.families.entry(target.clone()).or_default();
                if target == family && name != "segoe-symbol" {
                    fallbacks.insert(usize::from(!fallbacks.is_empty()), name.into());
                } else {
                    fallbacks.push(name.into());
                }
            }
        }
    }
    ctx.set_fonts(fonts);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draw(
        ctx: &egui::Context,
        app: &mut App,
        view: fn(&mut App, &mut Ui),
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(760.0, 520.0),
                )),
                events,
                ..Default::default()
            },
            |ui| view(app, ui),
        )
    }

    fn text_center(output: &egui::FullOutput, label: &str) -> Option<egui::Pos2> {
        fn find(shape: &egui::Shape, label: &str) -> Option<egui::Pos2> {
            match shape {
                egui::Shape::Text(text) if text.galley.text() == label => {
                    Some(text.visual_bounding_rect().center())
                }
                egui::Shape::Vec(shapes) => shapes.iter().find_map(|shape| find(shape, label)),
                _ => None,
            }
        }
        output.shapes.iter().find_map(|shape| {
            find(&shape.shape, label).filter(|pos| shape.clip_rect.contains(*pos))
        })
    }

    fn primary_button(pos: egui::Pos2, pressed: bool) -> egui::Event {
        egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        }
    }

    fn click(
        ctx: &egui::Context,
        app: &mut App,
        view: fn(&mut App, &mut Ui),
        label: &str,
    ) -> egui::FullOutput {
        // Panels use the previous frame's measured height for their initial clip rect.
        draw(ctx, app, view, vec![]);
        let output = draw(ctx, app, view, vec![]);
        let pos = text_center(&output, label).unwrap_or_else(|| panic!("{label:?} is not visible"));
        draw(
            ctx,
            app,
            view,
            vec![egui::Event::PointerMoved(pos), primary_button(pos, true)],
        );
        draw(ctx, app, view, vec![primary_button(pos, false)])
    }

    fn panel_rect(ctx: &egui::Context, id: &str) -> egui::Rect {
        egui::containers::panel::PanelState::load(ctx, egui::Id::new(id))
            .unwrap()
            .rect
    }

    fn drag_y(
        ctx: &egui::Context,
        app: &mut App,
        view: fn(&mut App, &mut Ui),
        from: egui::Pos2,
        delta: f32,
    ) {
        let to = from + egui::vec2(0.0, delta);
        draw(
            ctx,
            app,
            view,
            vec![egui::Event::PointerMoved(from), primary_button(from, true)],
        );
        draw(ctx, app, view, vec![egui::Event::PointerMoved(to)]);
        draw(ctx, app, view, vec![primary_button(to, false)]);
    }

    fn scroll_down(
        ctx: &egui::Context,
        app: &mut App,
        view: fn(&mut App, &mut Ui),
        pos: egui::Pos2,
    ) -> egui::FullOutput {
        draw(
            ctx,
            app,
            view,
            vec![
                egui::Event::PointerMoved(pos),
                egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: egui::vec2(0.0, -1800.0),
                    phase: egui::TouchPhase::Move,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        // Let egui apply the remainder of the smoothed wheel delta over several frames.
        for _ in 0..8 {
            draw(ctx, app, view, vec![]);
        }
        draw(ctx, app, view, vec![])
    }

    #[test]
    fn diagnostics_resize_scroll_and_copy_original_omitted_lines() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::with_args(
            &ctx,
            [
                "--config".into(),
                dir.path().join("missing.toml").into_os_string(),
            ],
        );
        app.input = (1..=50)
            .map(|i| format!(" omitted-{i}? "))
            .collect::<Vec<_>>()
            .join("\n");
        let view = App::generator_ui;
        click(&ctx, &mut app, view, "▸ Not Included / Unmatched (50)");
        let output = draw(&ctx, &mut app, view, vec![]);
        assert!(text_center(&output, " omitted-1? ").is_some());
        assert!(text_center(&output, " omitted-50? ").is_none());
        let panel = panel_rect(&ctx, "diagnostics_expanded");
        drag_y(&ctx, &mut app, view, panel.center_top(), -57.0);
        assert!(panel_rect(&ctx, "diagnostics_expanded").height() > panel.height() + 40.0);
        let output = scroll_down(&ctx, &mut app, view, panel.center());
        assert!(text_center(&output, " omitted-50? ").is_some());
        let output = click(&ctx, &mut app, view, "Copy List");
        assert!(
            output
                .platform_output
                .commands
                .contains(&egui::OutputCommand::CopyText(app.input.clone()))
        );
    }

    #[test]
    fn configuration_splitter_and_editor_reach_long_fields() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::with_args(
            &ctx,
            [
                "--config".into(),
                dir.path().join("missing.toml").into_os_string(),
            ],
        );
        let view = App::configuration_ui;
        click(&ctx, &mut app, view, "IPv6");
        draw(&ctx, &mut app, view, vec![]);
        let panel = panel_rect(&ctx, "configuration_splitter");
        drag_y(&ctx, &mut app, view, panel.center_bottom(), 54.0);
        assert!(panel_rect(&ctx, "configuration_splitter").height() > panel.height() + 40.0);
        let output = draw(&ctx, &mut app, view, vec![]);
        let name = text_center(&output, "Test Pattern").unwrap();
        let output = scroll_down(&ctx, &mut app, view, name);
        assert!(text_center(&output, "KUMA Template").is_some());
    }

    #[test]
    fn regex_editor_height_follows_mouse_drag() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::with_args(
            &ctx,
            [
                "--config".into(),
                dir.path().join("missing.toml").into_os_string(),
            ],
        );
        app.regex_height = 100.0;
        let view = App::configuration_ui;
        click(&ctx, &mut app, view, "IPv6");
        draw(&ctx, &mut app, view, vec![]);
        let handle_id = egui::Id::new(REGEX_RESIZE_ID);
        let before = ctx.read_response(handle_id).unwrap().interact_rect.center();
        let hover = draw(
            &ctx,
            &mut app,
            view,
            vec![egui::Event::PointerMoved(before)],
        );
        assert_eq!(
            hover.platform_output.cursor_icon,
            egui::CursorIcon::ResizeVertical
        );
        drag_y(&ctx, &mut app, view, before, 38.0);
        draw(&ctx, &mut app, view, vec![]);
        let after = ctx.read_response(handle_id).unwrap().interact_rect.center();
        assert!((app.regex_height - 138.0).abs() <= 1.0);
        assert!((after.y - before.y - 38.0).abs() <= 1.0);
    }

    #[test]
    fn clear_resets_both_panes_and_diagnostics_even_with_empty_input() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::with_args(
            &ctx,
            [
                "--config".into(),
                dir.path().join("missing.toml").into_os_string(),
            ],
        );
        let view = App::generator_ui;
        app.input = "https://example.org/path\nunknown?".into();
        app.generate();
        assert!(app.output.contains(r#"dst.host contains "example.org""#));
        assert!(
            app.output
                .contains(r#"uri contains "https://example.org/path""#)
        );
        assert_eq!(app.analysis.omitted.len(), 1);
        app.output = "manual edit".into();
        app.show_omitted = true;
        let output = click(&ctx, &mut app, view, "Clear");
        assert!(app.input.is_empty());
        assert!(app.output.is_empty());
        assert!(app.last_generated.is_empty());
        assert!(text_center(&output, "Manually edited").is_none());
        assert_eq!(app.analysis.raw, 0);
        assert!(app.analysis.counts.iter().all(|count| *count == 0));
        assert!(app.analysis.omitted.is_empty());

        app.output = "typed with no input".into();
        click(&ctx, &mut app, view, "Clear");
        assert!(app.output.is_empty());
    }

    #[test]
    fn rule_selection_and_generator_quick_toggles_work_at_minimum_window_size() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.toml");
        let mut app = App::with_args(&ctx, ["--config".into(), path.into_os_string()]);
        click(&ctx, &mut app, App::configuration_ui, "IPv6");
        assert_eq!(app.selected_rule, Some(2));
        app.test_pattern = "::1".into();
        let output = draw(&ctx, &mut app, App::configuration_ui, vec![]);
        assert!(text_center(&output, "Selected Rule Editor · #3").is_some());
        assert!(text_center(&output, "Match").is_some());
        click(&ctx, &mut app, App::configuration_ui, "Close");
        assert_eq!(app.selected_rule, None);
        assert!(app.test_pattern.is_empty());

        click(&ctx, &mut app, App::configuration_ui, "+ Add Rule");
        let added = app.rules.len() - 1;
        assert_eq!(app.selected_rule, Some(added));
        let output = draw(&ctx, &mut app, App::configuration_ui, vec![]);
        assert!(text_center(&output, "Invalid regex — hover for details").is_some());
        assert!(app.rules[added].rule.multi_match);
        assert!(!app.rules[added].rule.enabled);
        app.input = "192.0.2.1".into();
        app.analysis_dirty = true;
        click(&ctx, &mut app, App::generator_ui, "None");
        assert_eq!(app.analysis.unchecked, 1);
        click(&ctx, &mut app, App::generator_ui, "All");
        assert!(app.analysis.omitted.is_empty());
        assert!(!app.rules[added].rule.enabled);
    }

    #[test]
    fn filter_labels_keep_the_count_and_shorten_unicode_names() {
        assert_eq!(rule_filter_label("Long\n name", 2), "Long name (2)");
        let name = "Ж".repeat(24);
        assert_eq!(rule_filter_label(&name, 10), format!("{name} (10)"));
        assert_eq!(
            rule_filter_label(&format!("{name}X"), 10),
            format!("{name}... (10)")
        );
    }

    #[test]
    fn all_views_render_without_replacing_manual_filter_edits() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("не существует.toml");
        let mut app = App::with_args(&ctx, ["--config".into(), path.into_os_string()]);
        assert!(app.log.text().contains("Using embedded defaults."));

        app.input = "1[.]2.3.4\nunknown?\n1.2.3.4".into();
        app.generate();
        assert!(app.output.contains(r#"["1.2.3.4"]"#));
        app.output = "manual query".into();
        app.input.clear();
        app.target = Target::Kuma;
        app.analysis_dirty = true;
        app.show_omitted = true;
        for width in [760.0, 1250.0] {
            let input = || egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, 780.0),
                )),
                ..Default::default()
            };
            let _ = ctx.run_ui(input(), |ui| app.generator_ui(ui));
            let _ = ctx.run_ui(input(), |ui| app.configuration_ui(ui));
            let _ = ctx.run_ui(input(), |ui| app.log_ui(ui));
        }
        assert_eq!(app.output, "manual query");
        assert_eq!(app.analysis.raw, 0);
        app.generate();
        assert!(app.output.is_empty());
        assert_eq!(app.output, app.last_generated);
    }
}
