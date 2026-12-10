//! The desktop palette and shared egui treatments. Sizes are logical points.
use eframe::egui::emath::GuiRounding;
use std::path::PathBuf;

use eframe::egui::{
    self, Button, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Frame,
    Margin, Pos2, Rect, Response, RichText, Stroke, TextStyle, Ui, vec2,
};

pub const CANVAS: Color32 = Color32::from_rgb(0x10, 0x13, 0x18);
pub const SURFACE: Color32 = Color32::from_rgb(0x16, 0x1B, 0x22);
pub const WELL: Color32 = Color32::from_rgb(0x0C, 0x0F, 0x14);
pub const LINE: Color32 = Color32::from_rgb(0x25, 0x2C, 0x38);
pub const LINE_HOVER: Color32 = Color32::from_rgb(0x3B, 0x46, 0x59);
pub const TEXT: Color32 = Color32::from_rgb(0xE6, 0xED, 0xF3);
pub const MUTED: Color32 = Color32::from_rgb(0x8B, 0x94, 0x9E);
pub const HINT: Color32 = Color32::from_rgb(0x5C, 0x65, 0x73);
pub const ACCENT: Color32 = Color32::from_rgb(0x2E, 0xA0, 0x75);
pub const SUCCESS: Color32 = Color32::from_rgb(0x8B, 0xC5, 0xA9);
pub const WARNING: Color32 = Color32::from_rgb(0xCB, 0xAD, 0x78);
pub const ERROR: Color32 = Color32::from_rgb(0xDD, 0x91, 0x89);

pub const ROW_SELECTION: Color32 = Color32::from_rgb(0x1B, 0x2C, 0x2A);
const ACCENT_TINT: Color32 = Color32::from_rgb(0x1C, 0x35, 0x2F);
const ACCENT_TINT_HOVER: Color32 = Color32::from_rgb(0x23, 0x41, 0x38);
const ACCENT_HOVER: Color32 = Color32::from_rgb(0x46, 0xAE, 0x87);
const ACCENT_INK: Color32 = Color32::from_rgb(0x9F, 0xD3, 0xBF);
const HOVER: Color32 = Color32::from_rgb(0x20, 0x27, 0x31);
const WARNING_TINT: Color32 = Color32::from_rgb(0x32, 0x2C, 0x22);
const DELETE_FILL: Color32 = Color32::from_rgb(0x24, 0x16, 0x1A);
const DELETE_BORDER: Color32 = Color32::from_rgb(0x5E, 0x2B, 0x34);
const DELETE_TEXT: Color32 = Color32::from_rgb(0xE5, 0x78, 0x82);
const DELETE_HOVER_FILL: Color32 = Color32::from_rgb(0x38, 0x1C, 0x22);
const DELETE_HOVER_BORDER: Color32 = Color32::from_rgb(0x9E, 0x42, 0x50);
const DELETE_HOVER_TEXT: Color32 = Color32::from_rgb(0xFF, 0xB4, 0xBC);
const CONTROL_RADIUS: u8 = 6;
const PANEL_RADIUS: u8 = 8;
const CHIP_CHECKBOX_SIZE: f32 = 12.0;

pub const CONTROL_HEIGHT: f32 = 28.0;
pub const BODY_SIZE: f32 = 14.0;
pub const DETAIL_SIZE: f32 = 12.0;
pub const WORKSPACE_MARGIN: (i8, i8) = (16, 12);
pub const SPLIT_GAP: f32 = 8.0;

pub fn install(ctx: &egui::Context) {
    install_fonts(ctx);
    ctx.set_theme(egui::Theme::Dark);
    ctx.style_mut_of(egui::Theme::Dark, |style| {
        style.spacing.item_spacing = vec2(8.0, 6.0);
        style.spacing.button_padding = vec2(10.0, 4.0);
        style.spacing.interact_size.y = CONTROL_HEIGHT;
        style.spacing.icon_width = 14.0;
        style.spacing.icon_width_inner = 8.0;
        style.text_styles.extend([
            (TextStyle::Small, FontId::proportional(DETAIL_SIZE)),
            (TextStyle::Body, FontId::proportional(BODY_SIZE)),
            (TextStyle::Button, FontId::proportional(BODY_SIZE)),
            (TextStyle::Heading, FontId::proportional(17.0)),
            (TextStyle::Monospace, FontId::monospace(13.0)),
        ]);
        let v = &mut style.visuals;
        v.panel_fill = CANVAS;
        v.window_fill = SURFACE;
        v.window_stroke = hairline(LINE);
        v.window_corner_radius = PANEL_RADIUS.into();
        v.menu_corner_radius = CONTROL_RADIUS.into();
        v.extreme_bg_color = WELL;
        v.text_edit_bg_color = Some(WELL);
        v.code_bg_color = WELL;
        v.faint_bg_color = SURFACE;
        v.weak_text_color = Some(MUTED);
        v.hyperlink_color = ACCENT_INK;
        v.warn_fg_color = WARNING;
        v.error_fg_color = ERROR;
        v.selection.bg_fill = ACCENT_TINT_HOVER;
        v.selection.stroke = hairline(ACCENT);
        v.text_cursor.stroke = hairline(TEXT);
        v.text_cursor.blink = false;
        v.image_loading_spinners = false;
        v.widgets.noninteractive = widget(SURFACE, LINE, TEXT);
        v.widgets.inactive = widget(SURFACE, LINE, TEXT);
        v.widgets.hovered = widget(HOVER, LINE_HOVER, TEXT);
        v.widgets.active = widget(HOVER, ACCENT, TEXT);
        v.widgets.open = v.widgets.active;
    });
}

fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let dir = std::env::var_os("SystemRoot").map_or_else(
        || PathBuf::from(r"C:\Windows\Fonts"),
        |path| PathBuf::from(path).join("Fonts"),
    );
    for (name, filename, family, primary) in [
        (
            "segoe-symbol",
            "seguisym.ttf",
            FontFamily::Proportional,
            false,
        ),
        ("segoe-ui", "segoeui.ttf", FontFamily::Proportional, true),
        ("consolas", "consola.ttf", FontFamily::Monospace, true),
        (
            "cascadia-mono",
            "CascadiaMono.ttf",
            FontFamily::Monospace,
            true,
        ),
    ] {
        // Some Windows font entries are readable placeholders rather than font data.
        if let Ok(data) = std::fs::read(dir.join(filename))
            && data.len() >= 12
            && matches!(&data[..4], b"\0\x01\0\0" | b"OTTO" | b"ttcf")
        {
            fonts
                .font_data
                .insert(name.into(), FontData::from_owned(data).into());
            for (target, fallbacks) in &mut fonts.families {
                if *target == family && primary {
                    fallbacks.insert(0, name.into());
                } else {
                    fallbacks.push(name.into());
                }
            }
        }
    }
    ctx.set_fonts(fonts);
}

pub fn hairline(color: Color32) -> Stroke {
    Stroke::new(1.0, color)
}

fn widget(fill: Color32, border: Color32, ink: Color32) -> egui::style::WidgetVisuals {
    egui::style::WidgetVisuals {
        bg_fill: fill,
        weak_bg_fill: fill,
        bg_stroke: hairline(border),
        fg_stroke: hairline(ink),
        corner_radius: CONTROL_RADIUS.into(),
        expansion: 0.0,
    }
}

pub fn surface() -> Frame {
    Frame::new()
        .fill(SURFACE)
        .stroke(hairline(LINE))
        .corner_radius(PANEL_RADIUS)
        .inner_margin(10)
}

pub fn segment_track() -> Frame {
    Frame::new()
        .fill(WELL)
        .stroke(hairline(LINE_HOVER))
        .corner_radius(PANEL_RADIUS)
        .inner_margin(2)
}

pub fn toolbar() -> Frame {
    Frame::new()
        .fill(SURFACE)
        .inner_margin(Margin::symmetric(WORKSPACE_MARGIN.0, 8))
}

pub fn heading(text: impl Into<String>) -> RichText {
    RichText::new(text).size(15.0).strong()
}

pub fn metric(text: impl Into<String>) -> RichText {
    RichText::new(text)
        .monospace()
        .size(DETAIL_SIZE)
        .color(MUTED)
}

pub fn modified_badge(ui: &mut Ui) -> Response {
    Frame::new()
        .fill(WARNING_TINT)
        .corner_radius(10)
        .inner_margin(Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(RichText::new("Modified").small().color(WARNING))
        })
        .inner
}

#[derive(Clone, Copy)]
pub enum Action {
    Primary,
    Secondary,
    Ghost,
    Destructive,
    Delete,
    Confirmed,
    Tab(bool),
    Segment(bool),
    Chip { checked: bool, matched: bool },
}

impl Action {
    fn states(self) -> [egui::style::WidgetVisuals; 3] {
        let ghost = widget(Color32::TRANSPARENT, Color32::TRANSPARENT, MUTED);
        let hover = widget(HOVER, LINE_HOVER, TEXT);
        let focus = widget(HOVER, ACCENT, TEXT);
        let selected = widget(ACCENT_TINT, ACCENT, ACCENT_INK);
        let selected_hover = widget(ACCENT_TINT_HOVER, ACCENT, ACCENT_INK);
        match self {
            Self::Primary => [
                widget(ACCENT, ACCENT, WELL),
                widget(ACCENT_HOVER, ACCENT_HOVER, WELL),
                widget(ACCENT_HOVER, TEXT, WELL),
            ],
            Self::Secondary => [widget(SURFACE, LINE_HOVER, TEXT), hover, focus],
            Self::Ghost => [ghost, widget(HOVER, Color32::TRANSPARENT, TEXT), focus],
            Self::Destructive => [
                ghost,
                widget(HOVER, Color32::TRANSPARENT, ERROR),
                widget(HOVER, ERROR, ERROR),
            ],
            Self::Delete => {
                let hover = widget(DELETE_HOVER_FILL, DELETE_HOVER_BORDER, DELETE_HOVER_TEXT);
                [
                    widget(DELETE_FILL, DELETE_BORDER, DELETE_TEXT),
                    hover,
                    hover,
                ]
            }
            Self::Confirmed => [widget(SURFACE, LINE_HOVER, SUCCESS), hover, focus],
            Self::Tab(true)
            | Self::Segment(true)
            | Self::Chip {
                checked: true,
                matched: true,
            } => [
                selected,
                selected_hover,
                widget(ACCENT_TINT_HOVER, TEXT, ACCENT_INK),
            ],
            Self::Tab(false) | Self::Segment(false) => [ghost, hover, focus],
            Self::Chip { checked: true, .. } => [widget(HOVER, LINE, MUTED), hover, focus],
            Self::Chip { checked: false, .. } => [
                widget(SURFACE, LINE, MUTED),
                widget(HOVER, LINE_HOVER, MUTED),
                widget(HOVER, ACCENT, MUTED),
            ],
        }
    }

    pub fn show<'a>(self, ui: &mut Ui, label: impl Into<egui::Atom<'a>>) -> Response {
        self.add(ui, Button::new(label.into()))
    }

    pub fn add(self, ui: &mut Ui, button: Button<'_>) -> Response {
        self.button_layout(ui, button).response
    }

    fn button_layout(self, ui: &mut Ui, mut button: Button<'_>) -> egui::AtomLayoutResponse {
        let [idle, hover, active] = self.states();
        // Add the button directly to the parent so wrapping layouts move the entire control.
        let original = ui.style().clone();
        let style = ui.style_mut();
        style.visuals.widgets.inactive = idle;
        style.visuals.widgets.hovered = hover;
        style.visuals.widgets.active = active;
        match self {
            Self::Chip { .. } => {
                style.spacing.interact_size.y = 24.0;
                style.spacing.button_padding = vec2(7.0, 2.0);
            }
            Self::Segment(_) => {
                style.spacing.interact_size.y = 22.0;
                style.spacing.button_padding = vec2(8.0, 2.0);
            }
            Self::Tab(_) => style.spacing.button_padding.x = 13.0,
            Self::Ghost | Self::Destructive => {
                button = button.corner_radius(14).frame_when_inactive(false);
            }
            Self::Delete => {
                // Selected table cells override text color; keep the button's destructive ink.
                style.visuals.override_text_color = None;
                button = button.corner_radius(5).frame(true);
            }
            _ => {}
        }
        let response = button.wrap_mode(egui::TextWrapMode::Extend).atom_ui(ui);
        ui.set_style(original);
        response
    }
}

pub fn rule_chip(
    ui: &mut Ui,
    label: egui::text::LayoutJob,
    checked: bool,
    matched: bool,
) -> Response {
    let icon = egui::Id::new("rule_chip_checkbox");
    let layout = Action::Chip { checked, matched }.button_layout(
        ui,
        Button::new((
            egui::Atom::custom(icon, vec2(CHIP_CHECKBOX_SIZE, CHIP_CHECKBOX_SIZE)),
            label,
        ))
        .gap(6.0),
    );
    if let Some(rect) = layout.rect(icon) {
        let rect = rect.round_to_pixels(ui.pixels_per_point());
        let painter = ui.painter();
        let (fill, border) = if checked {
            (ACCENT_TINT, ACCENT)
        } else {
            (WELL, LINE_HOVER)
        };
        painter.rect(rect, 3, fill, hairline(border), egui::StrokeKind::Inside);
        if checked {
            let start = rect.min + vec2(3.0, 6.0);
            let elbow = rect.min + vec2(5.0, 8.0);
            let end = rect.min + vec2(9.0, 4.0);
            let stroke = Stroke::new(1.25, ACCENT_INK);
            painter.line_segment([start, elbow], stroke);
            painter.line_segment([elbow, end], stroke);
        }
    }
    layout.response
}

pub fn checkbox(ui: &mut Ui, value: &mut bool, label: &str) -> Response {
    ui.scope(|ui| {
        let style = ui.style_mut();
        let widgets = &mut style.visuals.widgets;
        for (visuals, border) in [
            (
                &mut widgets.inactive,
                if *value { ACCENT } else { LINE_HOVER },
            ),
            (
                &mut widgets.hovered,
                if *value { ACCENT_HOVER } else { MUTED },
            ),
            (&mut widgets.active, ACCENT_HOVER),
        ] {
            visuals.bg_fill = if *value { ACCENT_TINT } else { WELL };
            visuals.bg_stroke = hairline(border);
            visuals.fg_stroke = Stroke::new(1.5, ACCENT_INK);
            visuals.corner_radius = 4.into();
        }
        ui.checkbox(value, RichText::new(label).color(TEXT))
    })
    .inner
}

pub enum Edge {
    Top,
    Bottom,
    Right,
}

pub fn panel_grip(ui: &Ui, id: &str, rect: Rect, edge: Edge) {
    // Paint over egui's separator, but let Panel keep owning the resize hit region and state.
    let resize_id = egui::Id::new(id).with("__resize");
    let active = ui
        .ctx()
        .read_response(resize_id)
        .is_some_and(|r| r.hovered() || r.dragged());
    let (a, b) = match edge {
        Edge::Top => (rect.left_top(), rect.right_top()),
        Edge::Bottom => (rect.left_bottom(), rect.right_bottom()),
        Edge::Right => (rect.right_top(), rect.right_bottom()),
    };
    ui.painter().line_segment([a, b], Stroke::new(3.0, CANVAS));
    grip(ui, a, b, active);
}

pub fn grip(ui: &Ui, a: Pos2, b: Pos2, active: bool) {
    let color = if active { LINE_HOVER } else { LINE };
    ui.painter().line_segment([a, b], hairline(color));
    let size = if a.x == b.x {
        vec2(3.0, 30.0)
    } else {
        vec2(30.0, 3.0)
    };
    ui.painter().rect_filled(
        Rect::from_center_size(a.lerp(b, 0.5), size),
        CornerRadius::same(2),
        if active { ACCENT } else { LINE_HOVER },
    );
}

pub fn text_edit(edit: egui::TextEdit<'_>) -> egui::TextEdit<'_> {
    edit.margin(Margin::symmetric(9, 6))
}

/// egui 0.34 sizes multiline edits vertically in rows, not via `TextEdit::min_size`.
pub fn code_well<'a>(
    ui: &Ui,
    edit: egui::TextEdit<'a>,
    height: f32,
    read_only: bool,
) -> egui::TextEdit<'a> {
    let row = ui.text_style_height(&TextStyle::Monospace);
    let content_height = (height - 12.0).max(row);
    let rows = (content_height / row).floor();
    let margin = Margin {
        bottom: 6 + (content_height - rows * row).floor() as i8,
        ..Margin::symmetric(9, 6)
    };
    let edit = edit
        .code_editor()
        .desired_rows(rows as usize)
        .desired_width(ui.available_width());
    if read_only {
        edit.frame(
            Frame::new()
                .fill(WELL)
                .stroke(hairline(LINE))
                .corner_radius(CONTROL_RADIUS)
                .inner_margin(Margin {
                    bottom: margin.bottom - 2,
                    ..margin
                }),
        )
    } else {
        edit.margin(margin)
    }
}
