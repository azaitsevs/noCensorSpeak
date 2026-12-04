use std::mem::size_of;

use eframe::egui::Color32;
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, WPARAM},
    Graphics::Dwm::{
        DwmSetWindowAttribute, DWMWA_CAPTION_COLOR, DWMWA_COLOR_DEFAULT, DWMWA_TEXT_COLOR,
        DWMWA_USE_IMMERSIVE_DARK_MODE,
    },
    UI::{
        Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW},
        Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass},
        WindowsAndMessaging::{
            GetForegroundWindow, SystemParametersInfoW, SPI_GETHIGHCONTRAST, WA_INACTIVE,
            WM_ACTIVATE, WM_NCDESTROY, WM_SETTINGCHANGE, WM_THEMECHANGED,
        },
    },
};

use super::theme::{CANVAS, SECONDARY, SURFACE, TEXT};

pub(in crate::ui) fn install(hwnd: HWND) {
    if unsafe { SetWindowSubclass(hwnd, Some(caption_proc), 1, 0) } != 0 {
        apply(hwnd, unsafe { GetForegroundWindow() } == hwnd);
    }
}

fn rgb(color: Color32) -> u32 {
    u32::from_le_bytes([color.r(), color.g(), color.b(), 0])
}

fn apply(hwnd: HWND, active: bool) {
    let mut contrast = HIGHCONTRASTW {
        cbSize: size_of::<HIGHCONTRASTW>() as u32,
        ..Default::default()
    };
    let read = unsafe {
        SystemParametersInfoW(
            SPI_GETHIGHCONTRAST,
            contrast.cbSize,
            (&raw mut contrast).cast(),
            0,
        )
    };
    let use_palette = read != 0 && contrast.dwFlags & HCF_HIGHCONTRASTON == 0;
    let (surface, label) = if !use_palette {
        (DWMWA_COLOR_DEFAULT, DWMWA_COLOR_DEFAULT)
    } else if active {
        (rgb(SURFACE), rgb(TEXT))
    } else {
        (rgb(CANVAS), rgb(SECONDARY))
    };
    for (attribute, value) in [
        (DWMWA_USE_IMMERSIVE_DARK_MODE, u32::from(use_palette)),
        (DWMWA_CAPTION_COLOR, surface),
        (DWMWA_TEXT_COLOR, label),
    ] {
        // Older Windows versions keep their native rendering for unsupported attributes.
        unsafe {
            DwmSetWindowAttribute(
                hwnd,
                attribute as u32,
                (&raw const value).cast(),
                size_of::<u32>() as u32,
            )
        };
    }
}

unsafe extern "system" fn caption_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    id: usize,
    _: usize,
) -> LRESULT {
    if message == WM_NCDESTROY {
        unsafe { RemoveWindowSubclass(hwnd, Some(caption_proc), id) };
    }
    let result = unsafe { DefSubclassProc(hwnd, message, wparam, lparam) };
    match message {
        WM_ACTIVATE => apply(hwnd, wparam as u16 != WA_INACTIVE as u16),
        WM_SETTINGCHANGE | WM_THEMECHANGED => apply(hwnd, unsafe { GetForegroundWindow() } == hwnd),
        _ => {}
    }
    result
}
