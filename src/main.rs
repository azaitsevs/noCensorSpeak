#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
mod audio;
mod config;
mod game_proxy;
mod i18n;
mod instance;
mod network;
#[cfg(windows)]
mod overlay_runtime;
mod session;
#[cfg(windows)]
mod tray;
mod ui;

use eframe::egui;

const LOGO: &[u8] = include_bytes!("../assets/logo.png");
/// Simplified artwork for the in-app logo, which is drawn at 34-40 px.
pub(crate) const LOGO_UI: &[u8] = include_bytes!("../assets/app-icon-80-80.png");

fn main() -> eframe::Result {
    let icon = eframe::icon_data::from_png_bytes(LOGO).expect("embedded icon");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("noCensorSpeak")
            .with_inner_size([440.0, 552.0])
            .with_min_inner_size([352.0, 416.0])
            .with_icon(icon),
        persist_window: false,
        ..Default::default()
    };
    let result = eframe::run_native(
        "noCensorSpeak",
        options,
        Box::new(|cc| Ok(Box::new(ui::App::new(cc)))),
    );
    #[cfg(windows)]
    network::wait_for_shutdown();
    result
}
