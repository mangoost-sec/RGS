#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod config;
mod logger;
mod session;
mod theme;
mod worker;

fn window_icon() -> Option<eframe::egui::IconData> {
    eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")).ok()
}

fn main() -> eframe::Result {
    let mut options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1250.0, 780.0])
            .with_min_inner_size([760.0, 520.0]),
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };
    if let Some(icon) = window_icon() {
        options.viewport = options.viewport.with_icon(icon);
    }
    let result = eframe::run_native(
        "RequestGenerationSiem (RGS)",
        options,
        Box::new(|cc| Ok(Box::new(app::App::new(&cc.egui_ctx)))),
    );
    if let Err(error) = &result {
        let _ = rfd::MessageDialog::new()
            .set_title("RequestGenerationSiem could not start")
            .set_level(rfd::MessageLevel::Error)
            .set_description(error.to_string())
            .show();
    }
    result
}

#[cfg(test)]
mod tests {
    #[test]
    fn embedded_window_icon_is_rgba() {
        let icon = super::window_icon().unwrap();
        assert_eq!((icon.width, icon.height), (512, 512));
        assert_eq!(icon.rgba.len(), 512 * 512 * 4);
        assert!(icon.rgba.chunks_exact(4).any(|pixel| pixel[3] != 0));
    }
}
