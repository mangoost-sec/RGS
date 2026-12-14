use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use eframe::egui::{self, Button, Frame, Layout, Panel, RichText, ScrollArea, TextEdit, Ui};
use egui_extras::{Column, TableBuilder};

use crate::{
    config,
    logger::Log,
    session::{ActiveRule, OutputPages, Session},
    theme::{self, Action, Edge},
    worker::{Job, Worker},
};

use rgs_core::{Analysis, Config, MAX_RULES, Rule, Target};
const REGEX_MIN_HEIGHT: f32 = 72.0;
const REGEX_MAX_HEIGHT: f32 = 600.0;
const REGEX_RESIZE_ID: &str = "selected_regex_resize";
const HELP_TITLE: &str = "Справка — RequestGenerationSiem (RGS)";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Generator,
    Configuration,
    Log,
}

enum FileResult {
    Load(PathBuf, Result<(Config, Vec<ActiveRule>, Log), String>),
    Save(PathBuf, bool, Result<Config, String>),
}

pub struct App {
    file_task: Option<std::thread::JoinHandle<FileResult>>,
    ctx: egui::Context,
    session: Session,
    worker: Worker,
    preview_at: Option<Instant>,
    generating: bool,
    defaults: Config,
    embedded: bool,
    save_hint: Option<String>,
    tab: Tab,
    show_help: bool,
    target: Target,
    input: String,
    output: String,
    pages: OutputPages,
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
        theme::install(ctx);
        let mut log = Log::default();
        let mut config_error = None;
        let mut save_blocked = false;
        let defaults = Config::embedded().unwrap_or_else(|error| {
            config_error = Some(format!("Embedded defaults unavailable: {error}"));
            Config { rules: Vec::new() }
        });
        let mut embedded = false;
        let args: Vec<_> = args.into_iter().collect();
        let explicit = !args.is_empty();
        let config_path = config::startup_path(args).unwrap_or_else(|error| {
            log.push(&error);
            config_error = Some(error.to_string());
            save_blocked = true;
            PathBuf::new()
        });
        let saved_config = if config_path.as_os_str().is_empty() {
            embedded = true;
            defaults.clone()
        } else {
            match config::load(&config_path) {
                Ok(config) => {
                    log.push(format!("Loaded configuration: {}", config_path.display()));
                    config
                }
                Err(error) => {
                    let missing = error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound);
                    if missing {
                        if explicit {
                            config_error = Some(format!(
                                "Requested config not found: {}. Using embedded defaults.",
                                config_path.display()
                            ));
                        }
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
                    embedded = true;
                    defaults.clone()
                }
            }
        };
        let rules = editor_rules(&saved_config, &mut log);
        Self {
            file_task: None,
            ctx: ctx.clone(),
            worker: Worker::new(ctx.clone()),
            session: Session::default(),
            preview_at: None,
            generating: false,
            defaults,
            embedded,
            save_hint: None,
            tab: Tab::Generator,
            show_help: false,
            target: Target::MaxPatrol,
            input: String::new(),
            output: String::new(),
            pages: OutputPages::default(),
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
            regex_height: 112.0,
            saved_config,
            config_path,
            save_blocked,
            config_error,
            log,
        }
    }

    fn refresh_analysis(&mut self) {
        if self.analysis_dirty {
            self.analysis_dirty = false;
            self.session.source += 1;
            self.worker.invalidate(self.session.source);
            self.generating = false;
            self.copied_until = None;
            self.generation_error = None;
            self.analysis = Analysis::default();
            self.preview_at = Some(Instant::now() + Duration::from_millis(150));
        }
        if let Some(at) = self.preview_at {
            if Instant::now() >= at {
                self.submit(false)
            } else {
                self.ctx
                    .request_repaint_after(at.saturating_duration_since(Instant::now()));
            }
        }
        if !self.worker.busy {
            return;
        }
        self.ctx.request_repaint_after(Duration::from_millis(20));
        match self.worker.poll() {
            Ok(Some(report))
                if report.source == self.session.source
                    && report.output.is_some() == self.generating =>
            {
                self.worker.busy = false;
                self.generating = false;
                for (entry, selection) in self.rules.iter_mut().zip(report.rules) {
                    if entry.compiled.error() != selection.compiled.error()
                        && let Some(error) = selection.compiled.error()
                    {
                        self.log
                            .push(format!("{}: {error}", entry.rule.display_name()));
                    }
                    entry.compiled = selection.compiled;
                }
                match report.analysis {
                    Ok(a) => self.analysis = a,
                    Err(e) => {
                        self.analysis = Analysis::default();
                        self.generation_error = Some(e);
                    }
                }
                if let Some(output) = report.output {
                    if self.session.accepts(report.source, report.edits) {
                        self.finish_generation(output)
                    } else {
                        self.session.failed = true;
                        self.generation_error =
                            Some("Generation discarded: output was edited.".into());
                        self.log.push("Generation discarded: output was edited.");
                    }
                }
            }
            Err(e) => {
                self.worker.busy = false;
                self.generating = false;
                self.session.failed = true;
                self.generation_error = Some(e);
            }
            _ => {}
        }
    }
    fn submit(&mut self, generate: bool) {
        self.preview_at = None;
        if self.input.len() > rgs_core::MAX_INPUT {
            self.generation_error =
                Some("Input exceeds 4 MiB; split it into smaller batches.".into());
            if generate {
                self.session.failed = true;
                self.log.push("Generation blocked: input exceeds 4 MiB.");
            }
            return;
        }
        self.generating = generate;
        self.worker.submit(Job {
            source: self.session.source,
            edits: self.session.edits,
            input: self.input.clone(),
            rules: self.rules.clone(),
            generate: generate.then_some(self.target),
        });
        self.ctx.request_repaint();
    }
    fn generate(&mut self) {
        self.refresh_analysis();
        if !self.generating {
            self.submit(true);
        }
    }
    fn finish_generation(&mut self, result: Result<String, String>) {
        let a = &self.analysis;
        let emitted = if result.is_ok() { a.emitted() } else { 0 };
        let status = match &result {
            Err(_) => "Generation failed",
            Ok(out) if out.is_empty() => "No filter",
            Ok(_) => "Generated",
        };
        self.log.push(format!(
            "{status} ({}) — {} raw, {} blank, {} refanged, {} matched, {} covered, \
             {emitted} emitted values, {} omitted ({} duplicate, {} unchecked, {} unrecognized).",
            self.target,
            a.raw,
            a.blank,
            a.refanged,
            a.matched(),
            a.covered(),
            a.omitted.len(),
            a.duplicates,
            a.unchecked,
            a.unrecognized,
        ));
        for ((rule, values), count) in a.values().zip(&a.counts) {
            if rule.enabled && *count > 0 {
                self.log.push(format!(
                    "{}: {count} matched values, {} selected",
                    rule.display_name(),
                    values.len()
                ));
            }
        }
        for warning in &a.warnings {
            self.log.push(warning);
        }
        self.session.failed = result.is_err();
        self.copied_until = None;
        match result {
            Ok(output) => {
                self.output = output;
                self.pages.reset(&self.output);
                self.last_generated.clone_from(&self.output);
                self.session.generated = Some((self.session.source, self.target));
                self.generation_error = None;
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

    fn generator_status(&self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            let source = if self.embedded {
                "Embedded defaults".to_owned()
            } else {
                self.config_path.display().to_string()
            };
            ui.weak(if self.config_modified() {
                format!("{source} · Unsaved changes")
            } else {
                source
            });
            if self.worker.busy || self.preview_at.is_some() {
                ui.weak("Updating…");
            }
            if self.session.stale() && !self.output.is_empty() {
                ui.colored_label(theme::WARNING, "Stale filter — regenerate before copying");
            }
            if self.output.len() > 256 * 1024 {
                ui.colored_label(theme::WARNING, "Large filter — verify SIEM query limits.");
            }
        });
        for error in [self.config_error.as_ref(), self.generation_error.as_ref()]
            .into_iter()
            .flatten()
        {
            error_label(ui, error);
        }
        if let Some(error) = self.analysis.invalid.first() {
            error_label(ui, &format!("Incomplete preview: {error}"));
        }
        if let Some(warning) = self.analysis.warnings.first() {
            ui.colored_label(theme::WARNING, warning);
        }
    }
    fn generator_ui(&mut self, ui: &mut Ui) {
        self.refresh_analysis();
        theme::surface().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.weak("SIEM");
                let before = self.target;
                siem_picker(ui, &mut self.target);
                if before != self.target {
                    self.analysis_dirty = true;
                    self.refresh_analysis();
                }
                ui.separator();
                let label = if self.generating { "Working…" } else { "Generate" };
                if Action::Primary
                    .add(ui, Button::new(label).min_size(egui::vec2(88.0, 0.0)))
                    .clicked()
                {
                    self.generate();
                }
                let copied = self
                    .copied_until
                    .is_some_and(|until| Instant::now() < until);
                ui.add_enabled_ui(!self.output.is_empty(), |ui| {
                    let (action, label) = if copied {
                        (Action::Confirmed, "Copied")
                    } else {
                        (Action::Secondary, "Copy")
                    };
                    if action
                        .add(ui, Button::new(label).min_size(egui::vec2(68.0, 0.0)))
                        .clicked()
                    {
                        if self.session.stale() && !confirm(
                            "Stale filter",
                            "The previous filter may use a different input, configuration or SIEM. Copy anyway?",
                        ) {
                            return;
                        }
                        ui.ctx().copy_text(self.output.clone());
                        self.copied_until = Some(Instant::now() + Duration::from_secs(2));
                        ui.ctx().request_repaint_after(Duration::from_secs(2));
                    }
                });
                ui.add_enabled_ui(
                    !self.input.is_empty()
                        || !self.output.is_empty()
                        || !self.last_generated.is_empty(),
                    |ui| {
                        if Action::Destructive
                            .show(ui, "Clear")
                            .on_hover_text("Clear input and generated filter")
                            .clicked()
                        {
                            self.input.clear();
                            self.output.clear();
                            self.pages.reset("");
                            self.last_generated.clear();
                            self.session.generated = None;
                            self.session.failed = false;
                            self.generation_error = None;
                            self.copied_until = None;
                            self.analysis_dirty = true;
                        }
                    },
                );
            });
            self.generator_status(ui);
            ui.separator();
            self.refresh_analysis();
            ScrollArea::vertical()
                .id_salt("rule_checks")
                .max_height(90.0)
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(6.0, 5.0);
                        ui.spacing_mut().interact_size.y = 24.0;
                        ui.weak("Rule filters");
                        if Action::Ghost
                            .show(ui, "All")
                            .on_hover_text("Check all enabled rules")
                            .clicked()
                        {
                            self.set_enabled_checks(true);
                        }
                        if Action::Ghost
                            .show(ui, "None")
                            .on_hover_text("Uncheck all enabled rules")
                            .clicked()
                        {
                            self.set_enabled_checks(false);
                        }
                        for (i, entry) in self.rules.iter_mut().enumerate() {
                            let count = self.analysis.counts.get(i).copied().unwrap_or(0);
                            if entry.rule.enabled {
                                self.analysis_dirty |= rule_chip(ui, entry, count);
                            }
                        }
                    });
                });
        });
        self.refresh_analysis();
        let diagnostics = self.diagnostics_panel(ui);
        ui.add_space(2.0);
        let available_width = ui.available_width();
        let input = Panel::left("ioc_pane")
            .resizable(true)
            .default_size(available_width * 0.46)
            .size_range(190.0..=(available_width - 190.0 - theme::SPLIT_GAP).max(190.0))
            .frame(theme::surface())
            .show_separator_line(false)
            .show_inside(ui, |ui| {
                let metrics = format!(
                    "{} raw · {} unique · {} matched",
                    self.analysis.raw,
                    self.analysis.unique(),
                    self.analysis.matched()
                );
                input_header(ui, &metrics);
                if editor(
                    ui,
                    "ioc_editor",
                    &mut self.input,
                    "Paste one indicator per line.",
                ) {
                    self.analysis_dirty = true;
                    ui.ctx().request_repaint();
                }
            });
        egui::CentralPanel::default()
            .frame(Frame::new().inner_margin(egui::Margin {
                left: theme::SPLIT_GAP as i8,
                ..Default::default()
            }))
            .show_inside(ui, |ui| {
                theme::surface().show(ui, |ui| {
                    let modified = self.output != self.last_generated;
                    if modified && ui.available_width() < 245.0 {
                        ui.label(theme::heading("Generated SIEM Filter"));
                        ui.with_layout(
                            Layout::right_to_left(egui::Align::Center),
                            theme::modified_badge,
                        );
                    } else {
                        ui.horizontal(|ui| {
                            ui.label(theme::heading("Generated SIEM Filter"));
                            if modified {
                                ui.with_layout(
                                    Layout::right_to_left(egui::Align::Center),
                                    theme::modified_badge,
                                );
                            }
                        });
                    }
                    if self.pages.show(ui, &mut self.output, |ui, text| {
                        editor(
                            ui,
                            "output_editor",
                            text,
                            "Generate a filter, or edit it here.",
                        )
                    }) {
                        self.copied_until = None;
                        self.session.edits += 1;
                    }
                });
            });
        theme::panel_grip(ui, "ioc_pane", input.response.rect, Edge::Right);
        if let Some(rect) = diagnostics {
            theme::panel_grip(ui, "diagnostics_expanded", rect, Edge::Top);
        }
    }

    fn diagnostics_panel(&mut self, ui: &mut Ui) -> Option<egui::Rect> {
        let expanded = self.show_omitted;
        let panel = if expanded {
            Panel::bottom("diagnostics_expanded")
                .resizable(true)
                .default_size((ui.available_height() * 0.42).clamp(96.0, 184.0))
                .size_range(96.0..=(ui.available_height() - 112.0).max(96.0))
        } else {
            Panel::bottom("diagnostics_collapsed").exact_size(42.0)
        };
        let response = panel
            .frame(theme::surface().inner_margin(egui::Margin::symmetric(10, 5)))
            .show_separator_line(false)
            .show_inside(ui, |ui| {
                ui.take_available_space();
                ui.horizontal(|ui| {
                    let label = format!(
                        "{} Not Included / Unmatched ({})",
                        if expanded { "▾" } else { "▸" },
                        self.analysis.omitted.len()
                    );
                    if Action::Ghost
                        .show(ui, label)
                        .on_hover_text("Live preview for the current input and categories.")
                        .clicked()
                    {
                        self.show_omitted = !expanded;
                        ui.ctx().request_repaint();
                    }
                    if ui
                        .with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.add_enabled_ui(!self.analysis.omitted.is_empty(), |ui| {
                                Action::Secondary.show(ui, "Copy List")
                            })
                            .inner
                        })
                        .inner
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
                    if self.analysis.omitted.is_empty() {
                        ui.separator();
                        ui.weak("No lines to review.");
                    } else {
                        self.omissions(ui);
                    }
                }
            });
        Panel::bottom("diagnostics_gutter")
            .frame(Frame::NONE)
            .exact_size(theme::SPLIT_GAP)
            .show_separator_line(false)
            .show_inside(ui, |_| {});
        expanded.then_some(response.response.rect)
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
                        Column::initial(text_width * 0.23).at_least(90.0).clip(true),
                        3,
                    )
                    .column(
                        Column::initial(text_width * 0.36)
                            .at_least(145.0)
                            .clip(true),
                    )
                    .header(20.0, |mut row| {
                        for heading in ["Line", "Original", "Normalized", "Host", "Reason"] {
                            row.col(|ui| {
                                ui.strong(heading);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(21.0, self.analysis.omitted.len(), |mut row| {
                            let omitted = &self.analysis.omitted[row.index()];
                            row.col(|ui| {
                                ui.label(theme::metric(omitted.line.to_string()));
                            });
                            for text in [
                                omitted.original.as_str(),
                                omitted.normalized.as_deref().unwrap_or(""),
                                omitted.host.as_deref().unwrap_or(""),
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
        self.file_task = Some(std::thread::spawn(move || {
            let result = config::load(&path)
                .map(|config| {
                    let mut log = Log::default();
                    let rules = editor_rules(&config, &mut log);
                    (config, rules, log)
                })
                .map_err(|e| e.to_string());
            FileResult::Load(path, result)
        }));
        self.ctx.request_repaint();
    }

    fn poll_files(&mut self) {
        let Some(task) = self.file_task.as_ref() else {
            return;
        };
        if !task.is_finished() {
            self.ctx.request_repaint_after(Duration::from_millis(50));
            return;
        }
        let Some(task) = self.file_task.take() else {
            return;
        };
        match task.join() {
            Err(_) => self.report_config_error("Configuration task stopped unexpectedly".into()),
            Ok(FileResult::Save(path, retry, result)) => self.finish_save(path, retry, result),
            Ok(FileResult::Load(path, Ok((config, rules, log)))) => {
                self.log
                    .push(format!("Loaded configuration: {}", path.display()));
                self.rules = rules;
                if !log.text().is_empty() {
                    self.log.push(log.text());
                }
                self.select_rule(None);
                self.saved_config = config;
                self.embedded = false;
                self.save_hint = None;
                self.config_path = path;
                self.analysis_dirty = true;
                self.config_error = None;
                self.save_blocked = false;
            }
            Ok(FileResult::Load(path, Err(error))) => {
                self.report_config_error(format!("Could not load {}: {error}", path.display()))
            }
        }
    }

    fn save_as(&mut self) {
        if let Some(path) = config_dialog(&self.config_path)
            .set_file_name(config::FILE_NAME)
            .save_file()
        {
            self.save_config(path, false);
        }
    }
    fn save_config(&mut self, path: PathBuf, offer_retry: bool) {
        if self.rules.iter().any(|entry| {
            entry.rule.enabled
                && (entry.rule != *entry.compiled.rule() || entry.compiled.error().is_some())
        }) {
            self.report_config_error(
                "Wait for validation or fix invalid enabled rules before saving.".into(),
            );
            return;
        }
        let config = Config {
            rules: self.rules.iter().map(|entry| entry.rule.clone()).collect(),
        };
        self.file_task = Some(std::thread::spawn(move || {
            let result = config::save(&config, &path)
                .map(|()| config)
                .map_err(|e| e.to_string());
            FileResult::Save(path, offer_retry, result)
        }));
        self.ctx.request_repaint();
    }
    fn finish_save(&mut self, path: PathBuf, offer_retry: bool, result: Result<Config, String>) {
        match result {
            Ok(config) => {
                self.log
                    .push(format!("Saved configuration: {}", path.display()));
                self.saved_config = config;
                self.embedded = false;
                self.save_hint = Some(format!(
                    r#"Reopen with rgs.exe --config "{}""#,
                    path.display()
                ));
                self.config_path = path;
                self.config_error = None;
                self.save_blocked = false;
            }
            Err(error) => {
                self.report_config_error(format!(
                    "Could not save {}: {error}. Use Save As...",
                    path.display()
                ));
                if offer_retry
                    && confirm(
                        "Save failed",
                        "Could not write configuration. Save to another location?",
                    )
                {
                    self.save_as();
                }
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
        if self.file_task.is_some() {
            ui.label("Configuration file operation in progress…");
            return;
        }
        theme::surface().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.weak("Config:");
                let path = self.config_path.display().to_string();
                if self.config_modified() {
                    ui.label(
                        RichText::new("Unsaved changes")
                            .small()
                            .color(theme::WARNING),
                    );
                }
                ui.add(egui::Label::new(theme::metric(&path)).truncate())
                    .on_hover_text(path);
            });
            ui.horizontal_wrapped(|ui| {
                if Action::Secondary.show(ui, "Load Config...").clicked()
                    && let Some(path) = config_dialog(&self.config_path).pick_file()
                    && self.confirm_discard("Loading a config")
                {
                    self.load_config(path);
                }
                if ui
                    .add_enabled_ui(!self.save_blocked, |ui| {
                        Action::Secondary.show(ui, "Save Config")
                    })
                    .inner
                    .clicked()
                {
                    self.save_config(self.config_path.clone(), true);
                }
                if Action::Secondary.show(ui, "Save As...").clicked() {
                    self.save_as();
                }
                if Action::Ghost.show(ui, "Reset Defaults").clicked()
                    && self.confirm_discard("Resetting defaults")
                {
                    self.rules = editor_rules(&self.defaults, &mut self.log);
                    self.embedded = true;
                    self.select_rule(None);
                    self.analysis_dirty = true;
                    self.log.push("Reset rules to embedded defaults.");
                }
                ui.separator();
                if ui
                    .add_enabled_ui(self.rules.len() < MAX_RULES, |ui| {
                        Action::Secondary.show(ui, "+ Add Rule")
                    })
                    .inner
                    .clicked()
                {
                    self.rules
                        .push(ActiveRule::new(rgs_core::CompiledRule::new(Rule::draft())));
                    self.select_rule(Some(self.rules.len() - 1));
                    self.analysis_dirty = true;
                }
            });
            if let Some(hint) = &self.save_hint {
                ui.weak(hint);
            }
            if let Some(error) = &self.config_error {
                error_label(ui, error);
            }
        });
        ui.add_space(2.0);
        let available_height = ui.available_height();
        let has_editor = self.selected_rule.is_some();
        let panel = if has_editor {
            Panel::top("configuration_splitter")
                .resizable(true)
                .default_size((available_height * 0.30).clamp(88.0, 235.0))
                .size_range(88.0..=(available_height - 125.0).max(88.0))
        } else {
            Panel::top("configuration_unsplit").exact_size((available_height - 28.0).max(0.0))
        };
        let table = panel
            .frame(theme::surface().inner_margin(egui::Margin::symmetric(10, 4)))
            .show_separator_line(false)
            .show_inside(ui, |ui| {
                ui.take_available_space();
                // Share column widths and scroll state whether or not the editor is open.
                ui.scope_builder(
                    egui::UiBuilder::new().id(egui::Id::new("configuration_rule_table")),
                    |ui| self.rules_table(ui),
                );
            });
        if has_editor && let Some(index) = self.selected_rule {
            ui.add_space(theme::SPLIT_GAP);
            self.selected_rule_editor(ui, index);
            theme::panel_grip(
                ui,
                "configuration_splitter",
                table.response.rect,
                Edge::Bottom,
            );
        } else {
            ui.add_space(5.0);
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
        enum RowAction {
            Move(usize, usize),
            Delete(usize),
        }
        let mut action = None;
        let mut clicked_rule = None;
        let total = self.rules.len();
        let body_height = (ui.available_height() - 33.0).max(0.0);
        let reveal = std::mem::take(&mut self.reveal_selected_rule);
        ScrollArea::horizontal()
            .id_salt("config_columns")
            .show(ui, |ui| {
                ui.set_min_width(1000.0);
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.spacing_mut().interact_size.y = 24.0;
                let visuals = ui.visuals_mut();
                visuals.selection.bg_fill = theme::ROW_SELECTION;
                visuals.selection.stroke.color = theme::TEXT;
                let painter = ui.painter().clone();
                let mut table = TableBuilder::new(ui)
                    .id_salt("configuration_rules")
                    .resizable(true)
                    .sense(egui::Sense::click())
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .min_scrolled_height(0.0)
                    .max_scroll_height(body_height)
                    .column(Column::exact(82.0))
                    .column(Column::exact(56.0))
                    .column(Column::initial(119.0).at_least(62.0).clip(true))
                    .column(Column::initial(132.0).at_least(68.0).clip(true))
                    .columns(Column::initial(114.0).at_least(82.0).clip(true), 4)
                    .column(Column::exact(76.0).clip(true));
                if reveal && let Some(index) = self.selected_rule {
                    table = table.scroll_to_row(index, None).animate_scrolling(false);
                }
                table
                    .header(25.0, |mut row| {
                        for name in [
                            "Order",
                            "Enabled",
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
                                    egui::Label::new(
                                        RichText::new(name).small().color(theme::MUTED),
                                    )
                                    .truncate(),
                                );
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(28.0, total, |mut row| {
                            let index = row.index();
                            let selected = self.selected_rule == Some(index);
                            row.set_selected(selected);
                            let entry = &mut self.rules[index];
                            row.col(|ui| {
                                ui.add_space(7.0);
                                ui.spacing_mut().item_spacing.x = 2.0;
                                for (enabled, glyph, hint, offset) in [
                                    (index > 0, "↑", "Move up", -1),
                                    (index + 1 < total, "↓", "Move down", 1),
                                ] {
                                    if ui
                                        .add_enabled_ui(enabled, |ui| {
                                            Action::Ghost.add(
                                                ui,
                                                Button::new(glyph).min_size(egui::vec2(23.0, 0.0)),
                                            )
                                        })
                                        .inner
                                        .on_hover_text(hint)
                                        .clicked()
                                    {
                                        action = Some(RowAction::Move(
                                            index,
                                            index.saturating_add_signed(offset),
                                        ));
                                    }
                                }
                                ui.label(theme::metric((index + 1).to_string()));
                            });
                            row.col(|ui| {
                                ui.add_space(10.0);
                                self.analysis_dirty |=
                                    theme::checkbox(ui, &mut entry.rule.enabled, "")
                                        .on_hover_text("Enable this rule")
                                        .changed();
                            });
                            row.col(|ui| preview(ui, entry.rule.display_name(), false));
                            row.col(|ui| match entry.compiled.error() {
                                None => rule_preview(ui, &entry.rule.pattern),
                                Some(error) => {
                                    ui.colored_label(ui.visuals().error_fg_color, "Invalid rule")
                                        .on_hover_text(error);
                                }
                            });
                            for value in [
                                &entry.rule.mp_fields,
                                &entry.rule.mp_template,
                                &entry.rule.kuma_fields,
                                &entry.rule.kuma_template,
                            ] {
                                row.col(|ui| preview(ui, value, true));
                            }
                            row.col(|ui| {
                                if Action::Delete.show(ui, "Delete").clicked() {
                                    action = Some(RowAction::Delete(index));
                                }
                            });
                            let response = row.response();
                            let rect = response.rect;
                            let painter = painter.with_clip_rect(response.interact_rect);
                            painter.hline(
                                rect.x_range(),
                                rect.top() + 0.5,
                                theme::hairline(theme::LINE),
                            );
                            if selected {
                                painter.rect_filled(
                                    egui::Rect::from_min_size(
                                        rect.left_top(),
                                        egui::vec2(2.0, rect.height()),
                                    ),
                                    0,
                                    theme::ACCENT,
                                );
                            }
                            if response.clicked() {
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
                RowAction::Move(from, to) => {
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
                RowAction::Delete(index) => {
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
        let close = theme::surface()
            .show(ui, |ui| {
                let close = ui
                    .horizontal(|ui| {
                        ui.label(theme::heading(format!(
                            "Selected Rule Editor · #{}",
                            index + 1
                        )));
                        ui.separator();
                        self.analysis_dirty |=
                            theme::checkbox(ui, &mut entry.rule.enabled, "Enabled").changed();
                        ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                            Action::Ghost.show(ui, "Close")
                        })
                        .inner
                        .clicked()
                    })
                    .inner;
                if close {
                    return true;
                }
                ui.separator();
                ui.push_id(("selected_rule", index), |ui| {
                    ScrollArea::vertical()
                        .id_salt("rule_editor_fields")
                        .min_scrolled_height(0.0)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 4.0;
                            ui.columns_const(|[details, pattern]| {
                                self.analysis_dirty |=
                                    field_editor(details, "Name", &mut entry.rule.name, false);
                                details.add_space(4.0);
                                field_editor(details, "Test Pattern", &mut self.test_pattern, true);
                                test_pattern_result(details, entry, &self.test_pattern);
                                if regex_field(
                                    pattern,
                                    &mut entry.rule.pattern,
                                    &mut self.regex_height,
                                ) {
                                    self.analysis_dirty = true;
                                    pattern.ctx().request_repaint();
                                }
                                regex_status(pattern, entry);
                            });
                            self.analysis_dirty |= mapping_fields(ui, &mut entry.rule);
                            if let Some(error) = entry.compiled.error() {
                                error_label(ui, error);
                            }
                        });
                });
                false
            })
            .inner;
        if close {
            self.select_rule(None);
            ui.ctx().request_repaint();
        }
    }

    fn log_ui(&mut self, ui: &mut Ui) {
        theme::surface().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(theme::heading("Execution Log"));
                ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                    if Action::Destructive.show(ui, "Clear Log").clicked() {
                        self.log.clear();
                    }
                    if Action::Secondary.show(ui, "Copy Log").clicked() {
                        ui.ctx().copy_text(self.log.text().to_owned());
                    }
                });
            });
            ScrollArea::vertical()
                .stick_to_bottom(true)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let height = ui.available_height();
                    ui.visuals_mut().weak_text_color = Some(theme::HINT);
                    ui.add(theme::code_well(
                        ui,
                        TextEdit::multiline(&mut self.log.text()).hint_text("No log entries."),
                        height,
                        true,
                    ));
                });
        });
    }

    fn workspace_ui(&mut self, ui: &mut Ui) {
        if self.show_help
            && ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
        {
            self.show_help = false;
        }
        ui.painter().rect_filled(ui.max_rect(), 0, theme::CANVAS);
        Panel::top("navigation")
            .frame(theme::toolbar())
            .show_inside(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(theme::heading("RGS"));
                    ui.separator();
                    for (tab, label) in [
                        (Tab::Generator, "Generator"),
                        (Tab::Configuration, "Configuration"),
                        (Tab::Log, "Execution Log"),
                    ] {
                        let selected = self.tab == tab;
                        let response = Action::Tab(selected).show(ui, label);
                        response.widget_info(|| {
                            egui::WidgetInfo::selected(
                                egui::WidgetType::SelectableLabel,
                                true,
                                selected,
                                label,
                            )
                        });
                        if response.clicked() {
                            self.tab = tab;
                        }
                    }
                    ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                        if Action::Secondary
                            .add(
                                ui,
                                Button::new("?").min_size(egui::vec2(theme::CONTROL_HEIGHT, 0.0)),
                            )
                            .on_hover_text("Справка")
                            .clicked()
                        {
                            self.show_help = true;
                            ui.memory_mut(|mem| mem.stop_text_input());
                        }
                    });
                });
            });
        let (x, y) = theme::WORKSPACE_MARGIN;
        egui::CentralPanel::default()
            .frame(Frame::new().inner_margin(egui::Margin::symmetric(x, y)))
            .show_inside(ui, |ui| match self.tab {
                Tab::Generator => self.generator_ui(ui),
                Tab::Configuration => self.configuration_ui(ui),
                Tab::Log => self.log_ui(ui),
            });
        if self.show_help {
            self.show_help = !help_dialog(ui);
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.poll_files();
        if ui.ctx().input(|i| i.viewport().close_requested())
            && (self.file_task.is_some() || !self.confirm_discard("Closing RGS"))
        {
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }
        self.refresh_analysis();
        self.workspace_ui(ui);
        self.refresh_analysis();
    }
}

// Return true when the footer button is clicked. Escape is handled before drawing the workspace.
fn help_dialog(ui: &Ui) -> bool {
    let ctx = ui.ctx();
    let bounds = ctx.content_rect();
    let id = egui::Id::new("rgs_help_dialog");
    let order = egui::Order::Foreground;
    ctx.memory_mut(|mem| mem.set_modal_layer(egui::LayerId::new(order, id)));
    ui.painter()
        .rect_filled(bounds, 0, egui::Color32::from_black_alpha(128));

    let width = (bounds.width() - 48.0).clamp(280.0, 568.0);
    let scroll_height = (bounds.height() - 120.0).clamp(120.0, 460.0);
    egui::Window::new(HELP_TITLE)
        .id(id)
        .order(order)
        .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
        .default_width(width)
        .movable(false)
        .collapsible(false)
        .resizable(false)
        .fade_in(false)
        .fade_out(false)
        .show(ctx, |ui| {
            ui.set_width(width);
            ScrollArea::vertical()
                .max_height(scroll_height)
                .auto_shrink([false, true])
                .show(ui, help_text);
            ui.separator();
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                Action::Secondary.show(ui, "Закрыть").clicked()
            })
            .inner
        })
        .and_then(|response| response.inner)
        .unwrap_or(false)
}

fn help_text(ui: &mut Ui) {
    let sections: &[(&str, &[&str])] = &[
        (
            "Назначение",
            &[
                "RGS — портативный локальный генератор WHERE-фильтров для MaxPatrol SIEM \
                 (PDQL) и Kaspersky KUMA (ClickHouse SQL) из списков индикаторов (IoC).",
            ],
        ),
        (
            "Вкладка Generator",
            &[
                "Вставьте индикаторы в IoC Input по одному на строку. RGS убирает пустые \
                 строки и дубли, переводит хеши в нижний регистр и восстанавливает \
                 экранированные индикаторы (refang: [.] и (dot) → точка, hxxp:// → http://, [@] → @).",
                "Из полного URL дополнительно извлекается хост (домен или IP), чтобы \
                 фильтры по URL и Domain/IPv4/IPv6 могли формироваться одновременно.",
                "Выберите SIEM, отметьте нужные категории в Rule filters (All — отметить все, \
                 None — снять все) и нажмите Generate.",
                "Большие фильтры показаны по страницам. Copy копирует весь фильтр, \
                 Clear очищает и ввод, и результат.",
                "Not Included / Unmatched показывает пропущенные строки и причины: \
                 Unrecognized — не распознано, Category unchecked (…) — категория не отмечена, \
                 Duplicate removed — удалён дубль.",
            ],
        ),
        (
            "Логика правил",
            &[
                "Все включённые в Configuration правила работают независимо. Один URL может \
                 дать совпадения в URL, Domain и Raw, если эти правила включены. Чтобы убрать \
                 лишнюю категорию из результата, снимите её галочку в Generator.",
            ],
        ),
        (
            "Вкладка Configuration и шаблоны",
            &[
                "Кнопка + Add Rule добавляет новое правило. До настройки оно выключено.",
                "В Selected Rule Editor потяните мышью за нижнюю границу Regex, чтобы \
                 изменить высоту поля. Test Pattern проверяет строку как есть, напрямую по регулярному выражению.",
                "{field} — поле из списка. Если полей несколько, перечислите их через запятую: \
                 условия объединятся через OR.",
                "{val} — одно значение. Кавычки в шаблоне обязательны, \
                 например \"{val}\" или '%{val}%'.",
                "{list} — список значений в кавычках для выбранной SIEM: \
                 {field} in [{list}] или {field} IN ({list}).",
                "Конфигурация сохраняется в rgs_config.toml рядом с rgs.exe. Чтобы открыть \
                 другой файл, выберите Load Config... или запустите rgs.exe с параметром --config <путь>.",
            ],
        ),
    ];
    for &(heading, paragraphs) in sections {
        ui.label(theme::heading(heading));
        for paragraph in paragraphs {
            ui.label(*paragraph);
        }
        ui.add_space(8.0);
    }
}

fn siem_picker(ui: &mut Ui, target: &mut Target) {
    theme::segment_track().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            for (option, label) in [
                (Target::MaxPatrol, "MaxPatrol SIEM"),
                (Target::Kuma, "KUMA"),
            ] {
                let selected = *target == option;
                let response = Action::Segment(selected).show(ui, label);
                response.widget_info(|| {
                    egui::WidgetInfo::selected(egui::WidgetType::RadioButton, true, selected, label)
                });
                if response.clicked() {
                    *target = option;
                }
            }
        });
    });
}

fn input_header(ui: &mut Ui, metrics: &str) {
    let title = theme::heading("IoC Input");
    let font = egui::FontId::monospace(theme::DETAIL_SIZE);
    let width = ui
        .painter()
        .layout_no_wrap(metrics.to_owned(), font, theme::MUTED)
        .size()
        .x;
    if ui.available_width() >= width + 78.0 {
        ui.horizontal(|ui| {
            ui.label(title);
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(theme::metric(metrics))
            });
        });
    } else {
        ui.label(title);
        ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add(egui::Label::new(theme::metric(metrics)).truncate())
                .on_hover_text(metrics);
        });
    }
}

fn editor(ui: &mut Ui, id: &str, text: &mut String, hint: &str) -> bool {
    let height = ui.available_height();
    ScrollArea::vertical()
        .id_salt(id)
        .min_scrolled_height(0.0)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.visuals_mut().weak_text_color = Some(theme::HINT);
            ui.add(theme::code_well(
                ui,
                TextEdit::multiline(text).hint_text(hint),
                height,
                false,
            ))
            .changed()
        })
        .inner
}

fn test_pattern_result(ui: &mut Ui, entry: &ActiveRule, sample: &str) {
    let message = match entry.test(sample) {
        Err(error) if error.starts_with("Checking") || error.starts_with("Sample") => error,
        Err(_) => "Fix the regex to test a sample.",
        Ok(_) if sample.is_empty() => "Test an indicator against the regex as typed.",
        Ok(true) => "Match",
        Ok(_) => "No match",
    };
    ui.label(RichText::new(message).small().color(theme::MUTED));
}

fn regex_field(ui: &mut Ui, pattern: &mut String, height: &mut f32) -> bool {
    let caption = ui.label("Regex");
    let changed = ScrollArea::vertical()
        .id_salt("regex_scroll")
        .min_scrolled_height(*height)
        .max_height(*height)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.add(theme::code_well(
                ui,
                TextEdit::multiline(pattern),
                *height,
                false,
            ))
            .labelled_by(caption.id)
            .changed()
        })
        .inner;
    regex_resize_handle(ui, height);
    changed
}

fn regex_status(ui: &mut Ui, entry: &ActiveRule) {
    if entry.rule.pattern != entry.compiled.rule().pattern {
        ui.weak("Checking regex…");
        return;
    }
    match entry.test("") {
        Ok(_) => ui.label(
            RichText::new("Regex is valid")
                .small()
                .color(theme::SUCCESS),
        ),
        Err(error) => ui
            .label(
                RichText::new("Invalid regex — hover for details")
                    .small()
                    .color(theme::ERROR),
            )
            .on_hover_text(error),
    };
}

fn mapping_fields(ui: &mut Ui, rule: &mut Rule) -> bool {
    let mut changed = false;
    ui.add_space(5.0);
    ui.separator();
    ui.label(
        RichText::new(
            r#"{field}: field · {val}: quote as MP "{val}" or KUMA '{val}' · {list}: quoted list"#,
        )
        .small()
        .color(theme::MUTED),
    );
    ui.columns_const(|[mp, kuma]| {
        changed |= wrapped_field_editor(mp, "MP Fields", &mut rule.mp_fields);
        changed |= wrapped_field_editor(kuma, "KUMA Fields", &mut rule.kuma_fields);
    });
    ui.columns_const(|[mp, kuma]| {
        changed |= wrapped_field_editor(mp, "MP Template", &mut rule.mp_template);
        changed |= wrapped_field_editor(kuma, "KUMA Template", &mut rule.kuma_template);
    });
    changed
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
    theme::grip(
        ui,
        egui::pos2(rect.left(), rect.center().y),
        egui::pos2(rect.right(), rect.center().y),
        response.hovered() || dragging,
    );
}

fn rule_filter_label(name: &str, count: usize) -> String {
    let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = name.chars();
    let short: String = chars.by_ref().take(24).collect();
    let suffix = if chars.next().is_some() { "..." } else { "" };
    format!("{short}{suffix} {count}")
}

fn rule_chip(ui: &mut Ui, entry: &mut ActiveRule, count: usize) -> bool {
    let full_name = entry.rule.display_name();
    let label = rule_filter_label(full_name, count);
    let split = label.rfind(' ').expect("rule label ends with its count");
    let (name, count_text) = label.split_at(split);
    let mut job = egui::text::LayoutJob::default();
    for (text, font) in [
        (name, egui::FontId::proportional(theme::BODY_SIZE)),
        (count_text, egui::FontId::monospace(theme::DETAIL_SIZE)),
    ] {
        job.append(
            text,
            if text == count_text { 2.0 } else { 0.0 },
            egui::TextFormat::simple(font, egui::Color32::PLACEHOLDER),
        );
    }
    let tooltip = match entry.compiled.error() {
        None => full_name.into(),
        Some(error) => format!("{full_name}\n{error}"),
    };
    let mut response = theme::rule_chip(ui, job, entry.checked, count > 0).on_hover_text(tooltip);
    if response.clicked() {
        entry.checked = !entry.checked;
        response.mark_changed();
        ui.ctx().request_repaint();
    }
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::Checkbox, true, entry.checked, &label)
    });
    response.changed()
}

fn preview(ui: &mut Ui, value: &str, mono: bool) {
    let first_line = value.split(['\r', '\n']).next().unwrap_or_default();
    let text = if mono {
        RichText::new(first_line).monospace()
    } else {
        RichText::new(first_line)
    };
    ui.add(egui::Label::new(text).truncate().selectable(false))
        .on_hover_text(value);
}

fn rule_preview(ui: &mut Ui, value: &str) {
    preview(ui, value, true);
}

fn field_editor(ui: &mut Ui, label: &str, value: &mut String, mono: bool) -> bool {
    let caption = ui.label(label);
    let mut edit = TextEdit::singleline(value).desired_width(f32::INFINITY);
    if mono {
        edit = edit.font(egui::TextStyle::Monospace);
    }
    ui.add(theme::text_edit(edit))
        .labelled_by(caption.id)
        .changed()
}

fn wrapped_field_editor(ui: &mut Ui, label: &str, value: &mut String) -> bool {
    let caption = ui.label(label);
    let changed = ui
        .add(theme::text_edit(
            TextEdit::multiline(value)
                .font(egui::TextStyle::Monospace)
                .desired_rows(2)
                .desired_width(ui.available_width()),
        ))
        .labelled_by(caption.id)
        .changed();
    ui.add_space(4.0);
    changed
}

fn editor_rules(config: &Config, log: &mut Log) -> Vec<ActiveRule> {
    config
        .compile_rules()
        .into_iter()
        .enumerate()
        .map(|(index, rule)| {
            let entry = ActiveRule::new(rule);
            if let Some(error) = entry.compiled.error() {
                log_rule_error(log, index, entry.rule.display_name(), error);
            }
            entry
        })
        .collect()
}

fn log_rule_error(log: &mut Log, index: usize, name: &str, error: &str) {
    log.push(format!("Rule #{} ({name}): {error}", index + 1));
}

fn error_label(ui: &mut Ui, error: &str) {
    let summary = error.lines().next().unwrap_or("Error");
    ui.add(egui::Label::new(RichText::new(summary).color(theme::ERROR)).truncate())
        .on_hover_text(error);
}
fn confirm(title: &str, message: &str) -> bool {
    rfd::MessageDialog::new()
        .set_title(title)
        .set_description(message)
        .set_level(rfd::MessageLevel::Warning)
        .set_buttons(rfd::MessageButtons::OkCancel)
        .show()
        == rfd::MessageDialogResult::Ok
}
fn config_dialog(path: &Path) -> rfd::FileDialog {
    let dialog = rfd::FileDialog::new().add_filter("TOML configuration", &["toml"]);
    match path.parent() {
        Some(parent) => dialog.set_directory(parent),
        None => dialog,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settle(app: &mut App) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            app.poll_files();
            app.refresh_analysis();
            if app.preview_at.is_some() {
                app.submit(false);
            }
            if !app.worker.busy && app.file_task.is_none() {
                break;
            }
            assert!(Instant::now() < deadline, "worker timeout");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    fn draw(
        ctx: &egui::Context,
        app: &mut App,
        view: fn(&mut App, &mut Ui),
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        settle(app);
        let output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(760.0, 520.0),
                )),
                events,
                ..Default::default()
            },
            |ui| view(app, ui),
        );
        settle(app);
        output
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
    fn configuration_delete_buttons_fit_and_keep_their_style_on_selected_rows() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.toml");
        let mut app = App::with_args(&ctx, ["--config".into(), path.into_os_string()]);
        app.rules.truncate(2);
        app.select_rule(Some(0));
        let draw = |app: &mut App, events| {
            ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1250.0, 780.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| app.rules_table(ui),
            )
        };
        let _ = draw(&mut app, vec![]);
        let output = draw(&mut app, vec![]);
        let mut buttons = Vec::new();
        for shape in &output.shapes {
            match &shape.shape {
                egui::Shape::Rect(frame)
                    if frame.fill == egui::Color32::from_rgb(0x24, 0x16, 0x1A) =>
                {
                    assert!(shape.clip_rect.contains_rect(frame.rect));
                    assert_eq!(frame.corner_radius, egui::CornerRadius::same(5));
                    assert_eq!(
                        frame.stroke,
                        egui::Stroke::new(1.0, egui::Color32::from_rgb(0x5E, 0x2B, 0x34))
                    );
                    buttons.push(frame.rect);
                }
                egui::Shape::Text(text) if text.galley.text() == "Delete" => {
                    assert_eq!(
                        text.fallback_color,
                        egui::Color32::from_rgb(0xE5, 0x78, 0x82)
                    );
                }
                _ => {}
            }
        }
        assert_eq!(buttons.len(), 2);
        let pos = buttons[0].center();
        let _ = draw(&mut app, vec![egui::Event::PointerMoved(pos)]);
        let hovered = draw(&mut app, vec![]);
        assert!(hovered.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Rect(frame)
                if frame.rect.contains(pos)
                    && frame.fill == egui::Color32::from_rgb(0x38, 0x1C, 0x22)
                    && frame.stroke == egui::Stroke::new(1.0, egui::Color32::from_rgb(0x9E, 0x42, 0x50))
                    && frame.corner_radius == egui::CornerRadius::same(5)
        )));
        assert!(hovered.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Text(text)
                if text.galley.text() == "Delete"
                    && buttons[0].contains(text.visual_bounding_rect().center())
                    && text.fallback_color == egui::Color32::from_rgb(0xFF, 0xB4, 0xBC)
        )));
        let _ = draw(&mut app, vec![primary_button(pos, true)]);
        let _ = draw(&mut app, vec![primary_button(pos, false)]);
        assert_eq!(app.rules.len(), 1);
        assert_eq!(app.selected_rule, None);
    }

    #[test]
    fn configuration_mapping_fields_fit_in_aligned_columns_at_default_window_size() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.toml");
        let mut app = App::with_args(&ctx, ["--config".into(), path.into_os_string()]);
        app.select_rule(Some(2));
        let mut draw = || {
            ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1250.0, 780.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    ui.add_space(44.0); // Navigation bar.
                    let (x, y) = theme::WORKSPACE_MARGIN;
                    Frame::new()
                        .inner_margin(egui::Margin::symmetric(x, y))
                        .show(ui, |ui| app.configuration_ui(ui));
                },
            )
        };
        let _ = draw();
        let output = draw();
        let regex = ctx.read_response(egui::Id::new(REGEX_RESIZE_ID)).unwrap();
        // Look below the regex editor so table headers with the same labels cannot match.
        let mappings = egui::FullOutput {
            shapes: output
                .shapes
                .into_iter()
                .filter(|shape| shape.clip_rect.bottom() > regex.rect.bottom())
                .collect(),
            ..Default::default()
        };
        let mp_fields = text_center(&mappings, "MP Fields").unwrap();
        let kuma_fields = text_center(&mappings, "KUMA Fields").unwrap();
        let mp_template = text_center(&mappings, "MP Template").unwrap();
        let kuma_template = text_center(&mappings, "KUMA Template").unwrap();
        assert!(mp_template.y > mp_fields.y + 30.0);
        assert!(mp_fields.x < kuma_fields.x && mp_template.x < kuma_template.x);
        assert!((mp_fields.y - kuma_fields.y).abs() <= 2.0);
        assert!((mp_template.y - kuma_template.y).abs() <= 2.0);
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
        settle(&mut app);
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
        assert!(text_center(&output, "Modified").is_none());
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
    fn generator_can_uncheck_url_without_losing_domain_or_ip() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.toml");
        let mut app = App::with_args(&ctx, ["--config".into(), path.into_os_string()]);
        let view = App::generator_ui;
        app.input = "https://evil.example.com/a\nhttp://192.0.2.1/b".into();

        for include_url in [true, false] {
            click(&ctx, &mut app, view, "Generate");
            assert_eq!(
                app.output
                    .contains(r#"uri contains "https://evil.example.com/a""#),
                include_url
            );
            assert_eq!(
                app.output.contains(r#"uri contains "http://192.0.2.1/b""#),
                include_url
            );
            assert!(
                app.output
                    .contains(r#"dst.host contains "evil.example.com""#)
            );
            assert!(app.output.contains(r#"src.ip in ["192.0.2.1"]"#));
            assert!(app.analysis.omitted.is_empty());
            if include_url {
                click(&ctx, &mut app, view, "URL 2");
            }
        }
    }

    #[test]
    fn domain_test_pattern_and_generator_agree_on_normalized_samples() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.toml");
        let mut app = App::with_args(&ctx, ["--config".into(), path.into_os_string()]);
        let domain = app
            .rules
            .iter()
            .position(|entry| entry.rule.name == "Domain")
            .unwrap();
        app.select_rule(Some(domain));

        for (sample, matches) in [
            ("svchost.exe", false),
            ("config_stealer.dll", false),
            ("evil.com", true),
            ("evil.example.com", true),
            ("c2.xyz", true),
            ("test.onion", true),
        ] {
            app.test_pattern = sample.into();
            let editor = draw(&ctx, &mut app, App::configuration_ui, vec![]);
            let status = if matches { "Match" } else { "No match" };
            assert!(text_center(&editor, status).is_some(), "{sample}: {status}");

            app.input = sample.into();
            app.analysis_dirty = true;
            let generated = click(&ctx, &mut app, App::generator_ui, "Generate");
            assert!(
                text_center(&generated, if matches { "Domain 1" } else { "Domain 0" }).is_some()
            );
            assert_eq!(app.output.contains("dst.host"), matches, "{sample}");
        }
    }

    #[test]
    fn russian_help_is_modal_scrolls_and_closes_by_button_or_escape() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.toml");
        let mut app = App::with_args(&ctx, ["--config".into(), path.into_os_string()]);
        let view = App::workspace_ui;

        let before = draw(&ctx, &mut app, view, vec![]);
        assert!(text_center(&before, "?").unwrap().x > 710.0);
        assert!(text_center(&before, HELP_TITLE).is_none());
        click(&ctx, &mut app, view, "?");
        let open = draw(&ctx, &mut app, view, vec![]);
        assert!(app.show_help);
        assert!(text_center(&open, HELP_TITLE).is_some());
        assert!(text_center(&open, "Назначение").is_some());

        click(&ctx, &mut app, view, "Configuration");
        assert!(app.tab == Tab::Generator);
        let last = "Конфигурация сохраняется в rgs_config.toml рядом с rgs.exe. Чтобы открыть \
                    другой файл, выберите Load Config... или запустите rgs.exe с параметром --config <путь>.";
        assert!(text_center(&open, last).is_none());
        let scrolled = scroll_down(&ctx, &mut app, view, egui::pos2(380.0, 260.0));
        assert!(text_center(&scrolled, last).is_some());

        click(&ctx, &mut app, view, "Закрыть");
        assert!(!app.show_help);
        assert!(text_center(&draw(&ctx, &mut app, view, vec![]), HELP_TITLE).is_none());

        click(&ctx, &mut app, view, "?");
        assert!(app.show_help);
        let closed = draw(
            &ctx,
            &mut app,
            view,
            vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        assert!(!app.show_help);
        assert!(text_center(&closed, HELP_TITLE).is_none());
    }

    #[test]
    fn generator_chips_and_copy_feedback_work_at_minimum_window_size() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.toml");
        let mut app = App::with_args(&ctx, ["--config".into(), path.into_os_string()]);
        let view = App::generator_ui;
        app.input = "example.org".into();

        let before = draw(&ctx, &mut app, view, vec![]);
        let domain = text_center(&before, "Domain 1").unwrap();
        let ipv4 = text_center(&before, "IPv4 0").unwrap();
        assert!(
            domain.y > ipv4.y + 20.0,
            "whole chips wrap onto another row"
        );
        click(&ctx, &mut app, view, "Domain 1");
        assert_eq!(app.analysis.unchecked, 1);
        click(&ctx, &mut app, view, "Domain 1");
        assert_eq!(app.analysis.unchecked, 0);

        click(&ctx, &mut app, view, "KUMA");
        assert!(app.target == Target::Kuma);
        click(&ctx, &mut app, view, "Generate");
        assert!(!app.output.is_empty());
        app.output.push_str(" manual edit");
        let output = click(&ctx, &mut app, view, "Copy");
        assert!(text_center(&output, "Modified").is_some());
        assert!(
            output
                .platform_output
                .commands
                .contains(&egui::OutputCommand::CopyText(app.output.clone()))
        );
        let output = draw(&ctx, &mut app, view, vec![]);
        assert!(text_center(&output, "Copied").is_some());
    }

    #[test]
    fn filter_labels_keep_the_count_and_shorten_unicode_names() {
        assert_eq!(rule_filter_label("Long\n name", 2), "Long name 2");
        let name = "Ж".repeat(24);
        assert_eq!(rule_filter_label(&name, 10), format!("{name} 10"));
        assert_eq!(
            rule_filter_label(&format!("{name}X"), 10),
            format!("{name}... 10")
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
        settle(&mut app);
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
        settle(&mut app);
        assert!(app.output.is_empty());
        assert_eq!(app.output, app.last_generated);
    }
    #[test]
    fn failed_save_keeps_dirty_state_and_path_and_save_as_recovers() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.toml");
        std::fs::write(&path, "broken[").unwrap();
        let mut app = App::with_args(&ctx, ["--config".into(), path.clone().into_os_string()]);
        assert!(app.embedded && app.save_blocked);
        app.rules[0].rule.enabled = false;
        app.analysis_dirty = true;
        settle(&mut app);
        app.save_config(dir.path().join("missing/new.toml"), false);
        settle(&mut app);
        assert!(app.config_modified());
        assert_eq!(app.config_path, path);
        assert!(app.config_error.is_some());
        let new_path = dir.path().join("правила.toml");
        app.save_config(new_path.clone(), false);
        settle(&mut app);
        assert!(!app.config_modified() && !app.save_blocked);
        assert_eq!(app.config_path, new_path);
        app.load_config(new_path);
        settle(&mut app);
        assert!(!app.rules[0].rule.enabled);
        assert_eq!(std::fs::read_to_string(path).unwrap(), "broken[");
    }
    #[test]
    fn failed_generation_and_slow_results_do_not_overwrite_edits() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::with_args(
            &ctx,
            [
                "--config".into(),
                dir.path().join("missing").into_os_string(),
            ],
        );
        app.input = "example.org".into();
        app.generate();
        settle(&mut app);
        assert!(!app.session.stale());
        app.generate();
        app.output = "manual".into();
        app.session.edits += 1;
        settle(&mut app);
        assert_eq!(app.output, "manual");
        app.rules[0].rule.pattern = "[".into();
        app.analysis_dirty = true;
        app.generate();
        settle(&mut app);
        assert!(app.session.stale());
        assert!(app.generation_error.is_some());
        assert_eq!(app.output, "manual");
        assert!(app.log.text().contains("Generation failed"));
        app.rules[0].rule.enabled = false;
        app.analysis_dirty = true;
        app.generate();
        app.input = "?".into();
        app.analysis_dirty = true;
        settle(&mut app);
        assert_eq!(app.output, "manual");
        assert_eq!(app.analysis.unrecognized, 1);
    }
    #[test]
    #[ignore = "manual Windows release baseline; timings depend on hardware"]
    fn release_workloads() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::with_args(
            &ctx,
            [
                "--config".into(),
                dir.path().join("missing").into_os_string(),
            ],
        );
        for (n, kind) in [
            (1000, "mixed"),
            (10000, "mixed"),
            (10000, "domains"),
            (10000, "omissions"),
        ] {
            app.input = (0..n)
                .map(|i| match (kind, i % 4) {
                    ("omissions", _) | ("mixed", 0) => format!("unknown-{i}?"),
                    ("mixed", 1) => format!("sample{i}.exe"),
                    ("mixed", 2) => format!("192.0.{}.{}", i / 256, i % 256),
                    _ => format!("host{i}.example.org"),
                })
                .collect::<Vec<_>>()
                .join("\n");
            for target in [Target::MaxPatrol, Target::Kuma] {
                app.target = target;
                app.analysis_dirty = true;
                let now = Instant::now();
                app.generate();
                settle(&mut app);
                let generation = now.elapsed();
                assert_eq!(app.analysis.raw, n);
                assert!(app.generation_error.is_none());
                let frame = Instant::now();
                let _ = draw(&ctx, &mut app, App::generator_ui, vec![]);
                println!(
                    "{kind} {n} {target}: {} bytes, worker {generation:?}, headless frame {:?}",
                    app.output.len(),
                    frame.elapsed()
                );
            }
        }
    }
}
