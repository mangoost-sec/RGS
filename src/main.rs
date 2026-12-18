#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod engine;
mod generator;
mod logger;
mod settings;
mod templates;

use cpui::{
    App, Bitmap, Color, CursorIcon, IconName as Icon, Options, Rect, Sizing, Theme, Ui, Window,
};
use engine::{Engine, Entry};
use generator::Document;
use logger::Log;
use rgs_core::{Analysis, Config, Target};
use settings::FileResult;
use std::{path::PathBuf, thread::JoinHandle};

#[derive(Clone, Copy, PartialEq, Hash)]
enum Tab {
    Generator,
    Templates,
    Configuration,
    Log,
}

struct Rgs {
    tab: Tab,
    input: String,
    output: Document,
    target: Target,
    analysis: Analysis,
    error: Option<String>,
    engine: Engine,
    rules: Vec<Entry>,
    next_id: u64,
    selected: Option<usize>,
    sample: String,
    templates: templates::Library,
    saved: Config,
    path: PathBuf,
    embedded: bool,
    save_blocked: bool,
    file_error: Option<String>,
    file: Option<JoinHandle<FileResult>>,
    log: Log,
    clipboard: Option<String>,
    exit: bool,
    show_omitted: bool,
    input_width: f32,
    report_height: f32,
    rules_width: f32,
    regex_height: f32,
}
impl Rgs {
    fn new(args: impl IntoIterator<Item = std::ffi::OsString>) -> Result<Self, String> {
        let args: Vec<_> = args.into_iter().collect();
        let explicit = !args.is_empty();
        let mut log = Log::default();
        let mut file_error = None;
        let mut save_blocked = false;
        let path = config::startup_path(args).unwrap_or_else(|e| {
            file_error = Some(e.to_string());
            save_blocked = true;
            PathBuf::new()
        });
        let mut embedded = true;
        let loaded = if save_blocked {
            None
        } else {
            match config::load(&path) {
                Ok(config) => {
                    embedded = false;
                    Some(config)
                }
                Err(e) => {
                    let missing = e
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound);
                    save_blocked = !missing;
                    if explicit || !missing {
                        file_error = Some(format!(
                            "Could not load {}: {e}. Using embedded defaults.",
                            path.display()
                        ));
                    }
                    None
                }
            }
        };
        let saved = match loaded {
            Some(c) => c,
            None => Config::embedded().map_err(|e| e.to_string())?,
        };
        if let Some(e) = &file_error {
            log.push(e);
        }
        if embedded {
            log.push("Using embedded defaults.");
        } else {
            log.push(format!("Loaded {}", path.display()));
        }
        let mut app = Self {
            tab: Tab::Generator,
            input: String::new(),
            output: Document::default(),
            target: Target::MaxPatrol,
            analysis: Analysis::default(),
            error: None,
            engine: Engine::default(),
            rules: vec![],
            next_id: 0,
            selected: None,
            sample: String::new(),
            templates: templates::Library::new(saved.templates.clone()),
            saved,
            path,
            embedded,
            save_blocked,
            file_error,
            file: None,
            log,
            clipboard: None,
            exit: false,
            show_omitted: false,
            input_width: 485.,
            report_height: 200.,
            rules_width: 315.,
            regex_height: 130.,
        };
        app.replace_rules(app.saved.compile_rules());
        Ok(app)
    }
    fn changed(&mut self) {
        self.output.stale = !self.output.text.is_empty();
        self.error = None;
        self.analysis = Analysis::default();
        self.engine.schedule(None);
    }
    fn poll(&mut self, ui: &mut Ui) {
        if let Some(expected) = self.clipboard.take() {
            if ui
                .clipboard_text()
                .is_some_and(|text| text.replace("\r\n", "\n") == expected)
            {
                ui.toast("Copied to clipboard").success();
            } else {
                ui.toast("Could not verify clipboard. Try again.").danger();
            }
        }
        self.poll_file(ui);
        let Some(report) = self.engine.poll(ui, &self.input, &self.rules) else {
            return;
        };
        for (entry, selected) in self.rules.iter_mut().zip(report.rules) {
            if entry.selected.compiled.error() != selected.compiled.error()
                && let Some(e) = selected.compiled.error()
            {
                self.log
                    .push(format!("{}: {e}", entry.draft.display_name()));
            }
            entry.selected = selected;
        }
        self.analysis = match report.preview {
            Ok(a) => a,
            Err(e) => {
                self.log.push(&e);
                self.error = Some(e);
                self.output.stale = true;
                return;
            }
        };
        if let Some(output) = report.output {
            let a = &self.analysis;
            if report.edits != self.output.edits {
                self.log.push("Discarded result after manual edit.");
                self.error = Some("Generation discarded: output was edited.".into());
                return;
            }
            match output {
                Ok(text) => {
                    self.error = None;
                    let status = if text.is_empty() {
                        ui.toast("No selected matches");
                        "No filter"
                    } else {
                        "Generated"
                    };
                    self.log.push(format!("{status} · {} · {} raw, {} blank, {} refanged, {} matched, {} covered, {} emitted values, {} omitted ({} duplicate, {} unchecked, {} unrecognized).",self.target,a.raw,a.blank,a.refanged,a.matched(),a.covered(),a.emitted(),a.omitted.len(),a.duplicates,a.unchecked,a.unrecognized));
                    for ((rule, values), count) in a.values().zip(&a.counts) {
                        if *count > 0 {
                            self.log.push(format!(
                                "{}: {count} matched, {} selected",
                                rule.display_name(),
                                values.len()
                            ));
                        }
                    }
                    for warning in &a.warnings {
                        self.log.push(warning);
                    }
                    self.output.replace(text);
                }
                Err(e) => {
                    self.log
                        .push(format!("Generation failed ({}): {e}", self.target));
                    self.error = Some(e);
                    self.output.stale = true;
                }
            }
        }
    }
    fn copy(&mut self, ui: &mut Ui, text: String) {
        ui.copy_text(&text);
        self.clipboard = Some(text.replace("\r\n", "\n"));
        ui.request_repaint();
    }
    fn history(&mut self, ui: &mut Ui) {
        ui.row().w_fill().gap(8).children(|ui| {
            ui.heading("Execution Log");
            ui.spacer();
            if ui
                .button("Copy Log")
                .icon(Icon::Copy)
                .disabled(self.log.text().is_empty())
                .clicked()
            {
                self.copy(ui, self.log.text().to_owned());
            }
            if ui.button("Clear Log").ghost().clicked() {
                self.log.clear();
            }
        });
        ui.scroll()
            .fill()
            .bg_surface()
            .bordered()
            .rounded_md()
            .p(10)
            .children(|ui| {
                ui.text(self.log.text())
                    .mono()
                    .text_sm()
                    .w_fill()
                    .selectable();
            });
    }
}
impl App for Rgs {
    fn ui(&mut self, ui: &mut Ui) {
        self.poll(ui);
        ui.column().fill().children(|ui| {
            ui.row()
                .w_fill()
                .bg_surface()
                .px(18)
                .py(10)
                .gap(12)
                .children(|ui| {
                    ui.heading("RGS");
                    ui.with_theme(navigation_theme(ui), |ui| {
                        ui.tabs(
                            &mut self.tab,
                            &[
                                (Tab::Generator, "Generator"),
                                (Tab::Templates, "Templates"),
                                (Tab::Configuration, "Configuration"),
                                (Tab::Log, "Execution Log"),
                            ],
                        );
                    });
                    ui.spacer();
                    if ui.button("Help").ghost().clicked() {
                        ui.open_dialog("help");
                    }
                });
            ui.separator();
            ui.column().fill().px(18).py(12).gap(10).children(|ui| {
                if let Some(e) = &self.file_error {
                    warning(ui, e);
                }
                ui.key(self.tab, |ui| match self.tab {
                    Tab::Generator => self.generator(ui),
                    Tab::Templates => self.templates_tab(ui),
                    Tab::Configuration => self.settings(ui),
                    Tab::Log => self.history(ui),
                });
            });
        });
        ui.dialog("help").title("Справка — RGS").children(|ui|{
            ui.scroll().w_fill().max_h(337).gap(8).children(|ui|{
            ui.heading("Генератор фильтров");
            ui.text("Вставьте по одному индикатору на строку. RGS восстанавливает hxxp, [.] и [at], удаляет дубли и извлекает хост из URL. Все включённые правила проверяются независимо.");
            ui.text("Выберите SIEM и категории, затем нажмите Generate. Фильтр можно редактировать. Copy копирует весь результат, включая все страницы. Clear очищает обе панели.");
            ui.text("Not Included / Unmatched показывает нераспознанные строки, дубли и исключённые категории. Copy List копирует исходные строки.");
            ui.heading("Шаблоны запросов");
            ui.text("Templates → New Template. Введите шаблон с переменными {{host}} и {{user}}, нажмите Detect Fields или настройте количество и имена полей вручную. Save Config сохраняет шаблоны и правила, но не введённые значения.");
            ui.text("Потяните нижнюю границу Query template, чтобы изменить высоту. Fill → заполните поля и нажмите Copy Query. {{host}} — подстановка без изменений, {{host:mp}} и {{host:kuma}} — строка с кавычками и экранированием. {{today}}, {{yesterday}}, {{now}} используют местное время.");
            ui.heading("Настройки");
            ui.text("Regex: PCRE (Legacy) на regex101.com, режим Unicode (UTF-8). Вставьте выражение без /…/ и флагов после него. Экранируйте / как \\/ даже внутри [ ]. Для поиска без учёта регистра используйте (?i). Движок PCRE2: фиксированная длина просмотра назад, обратные ссылки, ограничение перебора.");
            ui.text("Потяните нижнюю границу Regex, чтобы изменить высоту. Красным отмечены правила с ошибками.");
            ui.text("Configuration → выберите правило. Test Pattern проверяет исходную строку без нормализации. Для генерации все включённые правила должны быть корректными.");
            ui.text("{field} — имя поля. {list} — список в кавычках. Для {val} укажите кавычки: MP — \"{val}\", KUMA — '%{val}%'.");
            ui.text("Reset Defaults возвращает встроенные правила и шаблоны без записи на диск. Save As сохраняет отдельный файл. При запуске: rgs.exe --config <путь>.");
            });
            if ui.button("Закрыть").primary().clicked(){ui.close_dialog("help");}
        });
        if std::mem::take(&mut self.exit) {
            ui.open_dialog("exit");
        }
        if ui
            .alert_dialog("exit", "Discard unsaved configuration changes?")
            .confirm("Discard and exit")
            .danger()
            .confirmed()
        {
            ui.quit();
        }
        if self.engine.busy() {
            ui.request_repaint_after(std::time::Duration::from_millis(40));
        }
    }
    fn close_requested(&mut self, _: Window) -> bool {
        if self.file.is_some() {
            return false;
        }
        self.exit = self.dirty();
        !self.exit
    }
}
fn resize_handle(ui: &mut Ui, label: &'static str, height: &mut f32, maximum: f32) {
    let handle = ui.canvas(Sizing::FILL, 10).aria_label(label).paint(|p| {
        let (w, _) = p.size();
        let color = if p.response().hovered() || p.response().pressed() {
            p.theme().accent
        } else {
            p.theme().muted_foreground
        };
        p.rounded(Rect::new((w - 40.) / 2., 3., 40., 3.), 1.5, color);
    });
    if handle.hovered() || handle.pressed() {
        ui.set_cursor(CursorIcon::ResizeVertical);
        if handle.pressed() {
            ui.request_repaint();
        }
    }
    let pointer = ui.pointer();
    ui.local_mut(
        label,
        || None,
        |origin| {
            if handle.pressed()
                && let Some((_, y)) = pointer
            {
                let start = *origin.get_or_insert(y - *height);
                *height = (y - start).clamp(72., maximum);
            } else {
                *origin = None;
            }
        },
    );
}

fn warning(ui: &mut Ui, text: &str) {
    let color = ui.theme().warning;
    ui.text(text.lines().next().unwrap_or(text))
        .text_color(color)
        .w_fill()
        .truncate()
        .tooltip(text);
}
fn theme() -> Theme {
    let text = Color::hex(0xe6edf3);
    let well = Color::hex(0x0c0f14);
    Theme {
        background: Color::hex(0x101318),
        surface: Color::hex(0x161b22),
        foreground: text,
        muted: Color::hex(0x202731),
        muted_foreground: Color::hex(0x8b949e),
        border: Color::hex(0x252c38),
        border_strong: Color::hex(0x3b4659),
        secondary: Color::hex(0x252c38),
        secondary_foreground: text,
        accent_hover: Color::hex(0x46ae87),
        accent_foreground: well,
        selection: Color::hex(0x234138),
        success: Color::hex(0x8bc5a9),
        warning: Color::hex(0xcbad78),
        danger: Color::hex(0xe57882),
        ..Theme::dark()
            .with_accent(Color::hex(0x2ea075))
            .with_radius(6.)
            .compact()
    }
}

fn navigation_theme(ui: &Ui) -> Theme {
    Theme {
        foreground: Color::hex(0x9fd3bf),
        surface: Color::hex(0x1c352f),
        muted: Color::hex(0x0c0f14),
        ..ui.theme()
    }
}
fn run() -> Result<(), String> {
    let options = Options::new("RequestGenerationSiem (RGS)")
        .size(1250, 780)
        .min_size(760, 520)
        .theme(theme())
        .icon(Bitmap::from_png(include_bytes!("../assets/icon.png")).map_err(|e| e.to_string())?);
    cpui::run(options, Rgs::new(std::env::args_os().skip(1))?).map_err(|e| e.to_string())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        rfd::MessageDialog::new()
            .set_title("RGS could not start")
            .set_description(e)
            .set_level(rfd::MessageLevel::Error)
            .show();
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests;
