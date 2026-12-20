#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
mod audio;
mod config;
mod edition;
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
#[cfg(windows)]
mod update;

use eframe::egui;

const LOGO: &[u8] = include_bytes!("../assets/logo.png");
/// Simplified artwork for the in-app logo, which is drawn at 34-40 px.
pub(crate) const LOGO_UI: &[u8] = include_bytes!("../assets/app-icon-80-80.png");

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let icon = eframe::icon_data::from_png_bytes(edition::logo(LOGO)).expect("embedded icon");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(edition::name())
            .with_inner_size([440.0, 552.0])
            .with_min_inner_size([352.0, 416.0])
            .with_icon(icon),
        persist_window: false,
        ..Default::default()
    };
    #[cfg(windows)]
    let warmup = overlay_runtime::warm_up();
    let result = eframe::run_native(
        edition::name(),
        options,
        Box::new(|cc| Ok(Box::new(ui::App::new(cc)))),
    );
    #[cfg(windows)]
    network::wait_for_shutdown();
    #[cfg(windows)]
    if let Some(worker) = warmup {
        // Release the last lease before restarting into an updated executable.
        let _ = worker.join();
    }
    #[cfg(windows)]
    if result.is_ok() {
        update::restart()?;
    }
    result?;
    Ok(())
}
