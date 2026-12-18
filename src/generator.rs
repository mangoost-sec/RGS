use super::{Icon, Rgs, Target, Ui, navigation_theme, warning};
use cpui::TableColumn;

#[derive(Default)]
pub struct Document {
    pub text: String,
    pub stale: bool,
    pub edits: u64,
    generated: String,
    page: usize,
    starts: Vec<usize>,
    revision: u64,
}
impl Document {
    pub fn replace(&mut self, text: String) {
        self.stale = false;
        self.page = 0;
        self.revision += 1;
        self.starts.clear();
        if text.len() > 128 * 1024 {
            let mut start = 0;
            while start < text.len() {
                self.starts.push(start);
                let end = text.floor_char_boundary((start + 32768).min(text.len()));
                start = if end == text.len() {
                    end
                } else {
                    text[start..end]
                        .rfind('\n')
                        .filter(|&i| i > 16384)
                        .map_or(end, |i| start + i + 1)
                };
            }
        }
        self.generated.clone_from(&text);
        self.text = text;
    }
    fn pane(&mut self, ui: &mut Ui) {
        ui.column().fill().pl(6).gap(8).children(|ui| {
            ui.row().w_fill().gap(8).children(|ui| {
                ui.text("Generated filter").font_semibold();
                if self.stale && !self.text.is_empty() {
                    ui.badge("Stale").warning();
                }
                if self.generated != self.text {
                    ui.badge("Modified");
                }
                ui.spacer();
            });
            let edit = |ui: &mut Ui, text: &mut String| {
                ui.textarea(text)
                    .aria_label("Generated filter")
                    .mono()
                    .h_fill()
                    .placeholder("Generate a filter or edit it here.")
                    .changed()
            };
            if self.starts.is_empty() {
                if ui.key(self.revision, |ui| edit(ui, &mut self.text)) {
                    self.edits += 1;
                }
            } else {
                ui.row().gap(6).children(|ui| {
                    if ui
                        .button("Previous")
                        .small()
                        .disabled(self.page == 0)
                        .clicked()
                    {
                        self.page -= 1;
                    }
                    ui.text(format!("{} / {}", self.page + 1, self.starts.len()))
                        .mono();
                    if ui
                        .button("Next")
                        .small()
                        .disabled(self.page + 1 == self.starts.len())
                        .clicked()
                    {
                        self.page += 1;
                    }
                });
                let range = self.starts[self.page]
                    ..self
                        .starts
                        .get(self.page + 1)
                        .copied()
                        .unwrap_or(self.text.len());
                let mut part = self.text[range.clone()].to_owned();
                if ui.key((self.revision, self.page), |ui| edit(ui, &mut part)) {
                    for start in &mut self.starts[self.page + 1..] {
                        *start = *start - range.len() + part.len();
                    }
                    self.text.replace_range(range, &part);
                    self.edits += 1;
                }
            }
        });
    }
}
impl Rgs {
    pub fn generator(&mut self, ui: &mut Ui) {
        ui.row().w_fill().gap(8).children(|ui| {
            if ui.with_theme(navigation_theme(ui), |ui| {
                ui.segmented(&mut self.target).children(|g| {
                    g.item(Target::MaxPatrol, "MaxPatrol SIEM");
                    g.item(Target::Kuma, "KUMA");
                })
            }) {
                self.changed();
            }
            ui.spacer();
            if ui
                .button("Clear")
                .ghost()
                .disabled(self.input.is_empty() && self.output.text.is_empty())
                .clicked()
            {
                self.input.clear();
                self.output.replace(String::new());
                self.changed();
            }
            if ui
                .button("Copy")
                .outline()
                .icon(Icon::Copy)
                .disabled(self.output.text.is_empty())
                .tooltip("Copy the full edited filter, including all pages")
                .clicked()
            {
                if self.output.stale {
                    ui.open_dialog("stale");
                } else {
                    self.copy(ui, self.output.text.clone());
                }
            }
            if ui
                .button("Generate")
                .primary()
                .icon(Icon::Play)
                .loading(self.engine.generating())
                .clicked()
            {
                self.engine.schedule(Some((self.target, self.output.edits)));
            }
        });
        if ui.alert_dialog("stale","Copy the previous filter?").description("The input, target or rules changed, or generation failed. This filter may be out of date.").confirm("Copy anyway").confirmed(){self.copy(ui,self.output.text.clone());}
        let mut changed = false;
        ui.scroll().w_fill().max_h(100).children(|ui| {
            ui.flow().w_fill().gap(5).children(|ui| {
                for (value, label) in [(true, "All"), (false, "None")] {
                    if ui.button(label).ghost().small().clicked() {
                        for entry in &mut self.rules {
                            if entry.draft.enabled && entry.selected.checked != value {
                                entry.selected.checked = value;
                                changed = true;
                            }
                        }
                    }
                }
                for (i, entry) in self.rules.iter_mut().enumerate() {
                    if !entry.draft.enabled {
                        continue;
                    }
                    let count = self.analysis.counts.get(i).copied().unwrap_or(0);
                    let name = entry.draft.display_name();
                    let short = name.chars().take(24).collect::<String>();
                    changed |= ui.key(entry.id, |ui| {
                        let mut theme = ui.theme();
                        let (border, fill) = if count > 0 {
                            theme.foreground = theme.success;
                            (theme.accent, theme.surface.mix(theme.accent, 0.15))
                        } else {
                            theme.foreground = theme.muted_foreground;
                            (theme.border, theme.surface)
                        };
                        ui.row()
                            .rounded_md()
                            .border(1, border)
                            .bg(fill)
                            .px(7)
                            .py(4)
                            .children(|ui| {
                                ui.with_theme(theme, |ui| {
                                    ui.checkbox(
                                        &mut entry.selected.checked,
                                        format!("{short}  {count}"),
                                    )
                                    .aria_label(format!("Include {name}"))
                                    .tooltip(entry.selected.compiled.error().unwrap_or(name))
                                    .changed()
                                })
                            })
                    });
                }
            });
        });
        if changed {
            self.changed();
        }
        if let Some(e) = &self.error {
            warning(ui, e);
        } else if let Some(error) = self.analysis.invalid.first() {
            warning(ui, &format!("Incomplete preview: {error}"));
        } else if let Some(w) = self.analysis.warnings.first() {
            warning(ui, w);
        }
        if !self.output.starts.is_empty() {
            warning(
                ui,
                "Large filter. Copy includes all pages. Check query limits in the SIEM.",
            );
        }
        if self.show_omitted {
            let mut h = self.report_height;
            ui.resizable(&mut h)
                .vertical()
                .size_second()
                .min(100)
                .min_rest(125)
                .first(|ui| self.panes(ui))
                .second(|ui| self.omissions(ui));
            self.report_height = h;
        } else {
            self.panes(ui);
            self.report_bar(ui);
        }
    }
    fn panes(&mut self, ui: &mut Ui) {
        let mut width = self.input_width;
        ui.resizable(&mut width)
            .min(210)
            .min_rest(280)
            .first(|ui| {
                ui.column().fill().pr(6).gap(8).children(|ui| {
                    ui.row().w_fill().gap(8).children(|ui| {
                        ui.text("IoC input").font_semibold();
                        ui.spacer();
                        let a = &self.analysis;
                        if self.engine.busy() {
                            ui.text("Updating…").muted();
                        } else {
                            ui.text(format!(
                                "{} raw · {} unique · {} matched",
                                a.raw,
                                a.unique(),
                                a.matched()
                            ))
                            .text_sm()
                            .muted()
                            .truncate();
                        }
                    });
                    if ui
                        .textarea(&mut self.input)
                        .aria_label("IoC input")
                        .h_fill()
                        .mono()
                        .placeholder("Paste one indicator per line.")
                        .changed()
                    {
                        self.changed();
                    }
                });
            })
            .second(|ui| self.output.pane(ui));
        self.input_width = width;
    }
    fn report_bar(&mut self, ui: &mut Ui) {
        ui.row().w_fill().gap(8).children(|ui| {
            let icon = if self.show_omitted {
                Icon::ChevronDown
            } else {
                Icon::ChevronRight
            };
            if ui
                .button(format!(
                    "Not Included / Unmatched ({})",
                    self.analysis.omitted.len()
                ))
                .icon(icon)
                .ghost()
                .clicked()
            {
                self.show_omitted = !self.show_omitted;
                ui.request_repaint();
            }
            if ui
                .button("Copy List")
                .small()
                .disabled(self.analysis.omitted.is_empty())
                .clicked()
            {
                let list = self
                    .analysis
                    .omitted
                    .iter()
                    .map(|r| r.original.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                self.copy(ui, list);
            }
            ui.spacer();
            if self.dirty() {
                ui.badge("Unsaved rules").warning();
            }
            let source = if self.embedded {
                "Embedded defaults".to_owned()
            } else {
                self.path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned()
            };
            ui.text(source)
                .text_sm()
                .muted()
                .truncate()
                .tooltip(self.path.display());
        });
    }
    fn omissions(&mut self, ui: &mut Ui) {
        ui.column().fill().gap(5).children(|ui| {
            self.report_bar(ui);
            let cols = [
                TableColumn::new("Line").w(60),
                TableColumn::new("Original").resizable(),
                TableColumn::new("Normalized").resizable(),
                TableColumn::new("Host").resizable(),
                TableColumn::new("Reason").resizable(),
            ];
            ui.table(&cols, self.analysis.omitted.len())
                .h_fill()
                .show(|row, i| {
                    let r = &self.analysis.omitted[i];
                    row.text(r.line).mono();
                    row.text(&r.original).mono();
                    row.text(r.normalized.as_deref().unwrap_or("")).mono();
                    row.text(r.host.as_deref().unwrap_or("")).mono();
                    row.text(&r.reason);
                    row.tooltip(format!("{}\n{}", r.original, r.reason));
                });
        });
    }
}
