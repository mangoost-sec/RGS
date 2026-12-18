use super::{Icon, Rgs, Ui, navigation_theme, warning};
use chrono::Local;
use rgs_core::templates::{
    MAX_FIELDS, MAX_TEMPLATES, QueryTemplate, TimeValues, validate_templates,
};

pub struct Library {
    pub items: Vec<QueryTemplate>,
    index: usize,
    editing: bool,
    query_height: Option<f32>,
    values: Vec<String>,
}

impl Library {
    pub fn new(items: Vec<QueryTemplate>) -> Self {
        let values = items
            .first()
            .map_or_else(Vec::new, |t| vec![String::new(); t.fields.len()]);
        Self {
            items,
            index: 0,
            editing: false,
            query_height: None,
            values,
        }
    }

    fn select(&mut self, index: usize) {
        self.index = index;
        self.values = vec![String::new(); self.items.get(index).map_or(0, |t| t.fields.len())];
    }

    fn add(&mut self) {
        let n = (1..)
            .find(|n| !self.items.iter().any(|t| t.name == format!("Template {n}")))
            .unwrap();
        self.items.push(QueryTemplate {
            name: format!("Template {n}"),
            body: "{{field1}}".into(),
            fields: vec!["field1".into()],
        });
        self.select(self.items.len() - 1);
        self.editing = true;
    }

    fn toolbar(&mut self, ui: &mut Ui) {
        if !self.items.is_empty() {
            let options: Vec<_> = self
                .items
                .iter()
                .enumerate()
                .map(|(i, t)| {
                    (
                        i,
                        if t.name.trim().is_empty() {
                            "Untitled"
                        } else {
                            &t.name
                        },
                    )
                })
                .collect();
            if ui
                .select(&mut self.index, &options)
                .aria_label("Choose template")
                .w_fill()
                .changed()
            {
                self.select(self.index);
            }
            ui.with_theme(navigation_theme(ui), |ui| {
                ui.segmented(&mut self.editing).children(|g| {
                    g.item(false, "Fill");
                    g.item(true, "Edit");
                });
            });
        } else {
            ui.spacer();
        }
        if ui
            .button("New Template")
            .icon(Icon::Plus)
            .disabled(self.items.len() >= MAX_TEMPLATES)
            .clicked()
        {
            self.add();
        }
        if ui
            .button("Delete")
            .ghost()
            .icon(Icon::Trash)
            .disabled(self.items.is_empty())
            .clicked()
        {
            ui.open_dialog("remove-template");
        }
        if ui
            .alert_dialog("remove-template", "Delete this template?")
            .description("This removes the query and its field definitions.")
            .confirm("Delete template")
            .danger()
            .confirmed()
        {
            self.items.remove(self.index);
            self.select(self.index.saturating_sub(1));
            self.editing = false;
        }
    }
}

impl Rgs {
    pub fn templates_tab(&mut self, ui: &mut Ui) {
        if self.file.is_some() {
            ui.text("Configuration operation in progress…");
            return;
        }
        ui.row().w_fill().gap(8).children(|ui| {
            self.templates.toolbar(ui);
            self.save_controls(ui);
        });
        if self.templates.items.is_empty() {
            ui.text("Create a template to start building reusable queries.")
                .muted();
            return;
        }
        let mut warnings = usize::from(self.file_error.is_some());
        if self.rules.iter().any(|r| !r.valid()) {
            warning(ui, "Check enabled rules in Configuration before saving.");
            warnings += 1;
        }
        if let Err(e) = validate_templates(&self.templates.items) {
            warning(ui, &e);
            warnings += 1;
        }
        let lib = &mut self.templates;
        let t = &mut lib.items[lib.index];
        let (width, height) = ui.window_size();
        // Reserve room for the preview and the extra definition controls in Edit.
        let reserved = if lib.editing { 415. } else { 295. };
        let maximum = (height - reserved - warnings as f32 * 32.).max(72.);
        ui.key(lib.index, |ui| {
            if lib.editing {
                edit_definition(ui, t, &mut lib.values);
            }
            ui.row().fill().items_start().gap(16).children(|ui| {
                ui.column()
                    .w(if width < 950. { 274 } else { 340 })
                    .h_fill()
                    .gap(8)
                    .children(|ui| {
                        fields(ui, t, &mut lib.values, lib.editing);
                    });
                ui.column().fill().gap(8).children(|ui| {
                    query_editor(ui, t, lib.editing, &mut lib.query_height, maximum);
                    preview(ui, t, &lib.values);
                });
            });
        });
    }
}

fn query_editor(
    ui: &mut Ui,
    t: &mut QueryTemplate,
    editing: bool,
    preferred: &mut Option<f32>,
    maximum: f32,
) {
    ui.text("Query template");
    ui.column().w_fill().gap(0).children(|ui| {
        let mut height = preferred
            .unwrap_or(if maximum < 155. { 80. } else { 155. })
            .min(maximum);
        let editor = ui
            .textarea(&mut t.body)
            .aria_label("Query template")
            .mono()
            .w_fill()
            .h(height)
            .max_length(32768);
        if editing {
            editor.changed();
        } else {
            editor.read_only();
        }
        let before = height;
        super::resize_handle(ui, "Resize query template", &mut height, maximum);
        if height != before {
            *preferred = Some(height);
        }
    });
    if editing {
        ui.text("{{field}} inserts text as typed. Use {{field:mp}} or {{field:kuma}} for quoted strings.").muted().text_sm();
        ui.row().w_fill().gap(5).children(|ui| {
            ui.text("Insert").muted().text_sm();
            for name in ["{{today}}", "{{yesterday}}", "{{now}}"] {
                if ui.button(name).small().clicked() {
                    t.body.push_str(name);
                }
            }
        });
    }
}

fn edit_definition(ui: &mut Ui, t: &mut QueryTemplate, values: &mut Vec<String>) {
    ui.row().w_fill().gap(10).children(|ui| {
        ui.text("Name");
        ui.text_input(&mut t.name)
            .aria_label("Template name")
            .w_fill();
        ui.text("Fields");
        let mut count = t.fields.len();
        if ui
            .number_input(&mut count, 0..=MAX_FIELDS)
            .aria_label("Field count")
            .w(96)
            .changed()
        {
            t.fields.truncate(count);
            while t.fields.len() < count {
                let n = (1..)
                    .find(|n| !t.fields.contains(&format!("field{n}")))
                    .unwrap();
                t.fields.push(format!("field{n}"));
            }
            values.resize(count, String::new());
        }
        if ui
            .button("Detect Fields")
            .tooltip("Use the variables in the query, in order of appearance")
            .clicked()
        {
            match t.detect_fields() {
                Ok(names) => {
                    *values = names
                        .iter()
                        .map(|name| {
                            t.fields
                                .iter()
                                .position(|f| f == name)
                                .map(|i| values[i].clone())
                                .unwrap_or_default()
                        })
                        .collect();
                    t.fields = names;
                }
                Err(e) => {
                    ui.toast(e);
                }
            }
        }
    });
}

fn fields(ui: &mut Ui, t: &mut QueryTemplate, values: &mut [String], editing: bool) {
    ui.row().w_fill().children(|ui| {
        ui.heading(if editing { "Fields" } else { "Values" });
        ui.spacer();
        if ui
            .button("Clear Values")
            .ghost()
            .disabled(values.iter().all(String::is_empty))
            .clicked()
        {
            values.iter_mut().for_each(String::clear);
        }
    });
    if t.fields.is_empty() {
        ui.text("No values required.").muted();
    }
    ui.scroll().fill().gap(12).pr(6).children(|ui| {
        for (i, (field, value)) in t.fields.iter_mut().zip(values.iter_mut()).enumerate() {
            ui.key(i, |ui| {
                ui.column().w_fill().gap(5).children(|ui| {
                    if editing {
                        ui.row().w_fill().gap(6).children(|ui| {
                            if ui
                                .text_input(field)
                                .mono()
                                .aria_label(format!("Variable {}", i + 1))
                                .w_fill()
                                .changed()
                            {
                                value.clear();
                            }
                            if ui
                                .button("Insert")
                                .small()
                                .tooltip("Append variable to query")
                                .clicked()
                            {
                                t.body.push_str(&format!("{{{{{field}}}}}"));
                            }
                        });
                    } else {
                        ui.text(field.as_str()).mono().truncate().w_fill();
                    }
                    ui.text_input(value)
                        .aria_label(format!("Value for {field}"))
                        .placeholder("Enter value")
                        .w_fill()
                        .max_length(16384);
                });
            });
        }
    });
    ui.text("Values are not saved.").text_sm().muted();
}

fn preview(ui: &mut Ui, t: &QueryTemplate, values: &[String]) {
    if t.body.contains("{{now") {
        ui.request_repaint_after(std::time::Duration::from_secs(1));
    }
    let now = Local::now();
    let time = TimeValues {
        today: &now.format("%Y-%m-%d").to_string(),
        yesterday: &now.date_naive().pred_opt().unwrap().to_string(),
        now: &now.format("%Y-%m-%d %H:%M:%S").to_string(),
    };
    let result = t.preview(values, &time);
    let ready = result.as_ref().is_ok_and(|r| r.missing.is_empty());
    let mut text = match result {
        Ok(result) => result.text,
        Err(e) => {
            if t.validate().is_ok() {
                warning(ui, &e);
            }
            String::new()
        }
    };
    ui.row().w_fill().children(|ui| {
        ui.heading("Preview");
        ui.spacer();
        if ui
            .button("Copy Query")
            .primary()
            .icon(Icon::Copy)
            .disabled(!ready)
            .clicked()
        {
            ui.copy_text(&text);
        }
    });
    ui.textarea(&mut text)
        .aria_label("Query preview")
        .mono()
        .read_only()
        .w_fill()
        .h_fill();
    ui.text(if ready {
        "Ready to copy"
    } else {
        "Complete the template and all values to copy."
    })
    .muted()
    .text_sm();
}
