use eframe::egui;
use std::cell::Cell;
use std::io;
use std::mem::size_of;
use std::ptr;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use windows_sys::w;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass, Shell_NotifyIconW, NIF_ICON,
    NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETFOCUS,
    NIM_SETVERSION, NINF_KEY, NIN_SELECT, NOTIFYICONDATAW, NOTIFYICON_VERSION_4,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, DestroyIcon, DestroyMenu, GetCursorPos, GetSystemMetrics,
    IsIconic, IsWindowVisible, LoadImageW, PostMessageW, RegisterWindowMessageW, SendMessageW,
    SetClassLongPtrW, SetForegroundWindow, SetMenuDefaultItem, ShowWindow, TrackPopupMenu,
    GCLP_HICON, GCLP_HICONSM, HICON, ICON_BIG, ICON_SMALL, IMAGE_ICON, MF_STRING, SM_CXICON,
    SM_CXSMICON, SM_CYICON, SM_CYSMICON, SM_MENUDROPALIGNMENT, SW_HIDE, SW_RESTORE, SW_SHOW,
    SW_SHOWNOACTIVATE, TPM_LEFTALIGN, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTALIGN, TPM_RIGHTBUTTON,
    WM_APP, WM_CLOSE, WM_CONTEXTMENU, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NCDESTROY, WM_NULL,
    WM_PAINT, WM_SETICON,
};

const ICON_ID: u32 = 1;
const ICON_RESOURCE_ID: usize = 1; // Default resource ID used by build.rs.
const WM_TRAY_ICON: u32 = WM_APP + 0x31;
const OPEN: i32 = 1;
const QUIT: i32 = 2;
const NIN_KEYSELECT: u32 = NIN_SELECT | NINF_KEY;

pub struct Tray(Rc<State>);

fn local_icon(width: i32, height: i32) -> Option<HICON> {
    use windows_sys::Win32::UI::WindowsAndMessaging::CreateIconFromResourceEx;
    if !crate::edition::managed() { return None; }
    let bytes = crate::edition::logo(&[]);
    if bytes.is_empty() { return None; }
    // A PNG is a supported Windows icon resource. Keep the public multi-size icon as fallback.
    let handle = unsafe {
        CreateIconFromResourceEx(bytes.as_ptr(), bytes.len() as u32, 1, 0x00030000, width, height, 0)
    };
    (!handle.is_null()).then_some(handle)
}

/// Replaces the single-bitmap window icon with the multi-size icon embedded in
/// the executable, so the taskbar and Alt+Tab use the frame drawn for their size.
pub fn install_window_icon(hwnd: HWND) -> io::Result<()> {
    let module = unsafe { GetModuleHandleW(ptr::null()) };
    if module.is_null() {
        return Err(io::Error::last_os_error());
    }
    let load = |cx: i32, cy: i32| unsafe {
        if let Some(custom) = local_icon(cx,cy) { return custom; }
        LoadImageW(
            module,
            ICON_RESOURCE_ID as *const u16,
            IMAGE_ICON,
            cx,
            cy,
            0,
        )
    };
    let (big, small) = unsafe {
        (
            load(GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON)),
            load(GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON)),
        )
    };
    if big.is_null() {
        return Err(io::Error::last_os_error());
    }
    unsafe {
        SendMessageW(hwnd, WM_SETICON, ICON_BIG as WPARAM, big as LPARAM);
        SetClassLongPtrW(hwnd, GCLP_HICON, big as isize);
        if !small.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL as WPARAM, small as LPARAM);
            SetClassLongPtrW(hwnd, GCLP_HICONSM, small as isize);
        }
    }
    Ok(())
}

impl Tray {
    /// Installs the subclass on the thread that owns the eframe window.
    pub fn install(hwnd: HWND, ctx: egui::Context) -> io::Result<Self> {
        let taskbar_created = unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) };
        let close_message = unsafe { RegisterWindowMessageW(w!("nocensorspeak.close-request")) };
        if taskbar_created == 0 || close_message == 0 {
            return Err(io::Error::other(
                "Не удалось зарегистрировать сообщения трея",
            ));
        }
        let module = unsafe { GetModuleHandleW(ptr::null()) };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        let icon = unsafe {
            local_icon(GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON)).unwrap_or_else(|| LoadImageW(
                module,
                ICON_RESOURCE_ID as *const u16,
                IMAGE_ICON,
                GetSystemMetrics(SM_CXSMICON),
                GetSystemMetrics(SM_CYSMICON),
                0,
            ))
        };
        if icon.is_null() {
            return Err(io::Error::last_os_error());
        }

        let state = Rc::new(State {
            hwnd,
            ctx,
            icon,
            taskbar_created,
            close_message,
            close_wake: Arc::new(Mutex::new(CloseWake {
                hwnd: hwnd as usize,
                pending: false,
            })),
            attached: Cell::new(false),
            enabled: Cell::new(false),
            icon_live: Cell::new(false),
            hidden: Cell::new(false),
            menu_open: Cell::new(false),
            quit_requested: Cell::new(false),
        });
        let subclass_ref = Rc::into_raw(state.clone());
        if unsafe { SetWindowSubclass(hwnd, Some(window_proc), subclass_ref as usize, 0) } == 0 {
            // Win32 did not take the reference.
            unsafe { Rc::decrement_strong_count(subclass_ref) };
            return Err(io::Error::other("Не удалось подключить значок к окну"));
        }
        state.attached.set(true);
        Ok(Self(state))
    }

    pub fn set_enabled(&self, enabled: bool) {
        let state = &self.0;
        if state.enabled.replace(enabled) == enabled || !state.attached.get() {
            return;
        }
        if enabled {
            state.add_icon();
        } else {
            state.remove_icon();
            if state.hidden.get() && !state.quit_requested.get() {
                state.restore(false);
            }
        }
    }

    /// Wakes the native loop for an authenticated close request from another instance.
    pub fn close_waker(&self) -> impl Fn() + Send + Sync + 'static {
        let wake = self.0.close_wake.clone();
        let message = self.0.close_message;
        move || {
            let mut wake = wake.lock().unwrap();
            if wake.hwnd != 0 && !wake.pending {
                wake.pending = unsafe { PostMessageW(wake.hwnd as HWND, message, 0, 0) } != 0;
            }
        }
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        self.0.detach(false);
    }
}

struct CloseWake {
    hwnd: usize,
    pending: bool,
}

struct State {
    hwnd: HWND,
    ctx: egui::Context,
    icon: HICON,
    taskbar_created: u32,
    close_message: u32,
    close_wake: Arc<Mutex<CloseWake>>,
    attached: Cell<bool>,
    enabled: Cell<bool>,
    icon_live: Cell<bool>,
    hidden: Cell<bool>,
    menu_open: Cell<bool>,
    quit_requested: Cell<bool>,
}

impl State {
    fn icon_data(&self) -> NOTIFYICONDATAW {
        NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: ICON_ID,
            ..Default::default()
        }
    }

    fn add_icon(&self) {
        let mut data = self.icon_data();
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        data.uCallbackMessage = WM_TRAY_ICON;
        data.hIcon = self.icon;
        let mut tip = [0; 128];
        for (unit, ch) in tip.iter_mut().zip(crate::edition::name().encode_utf16()) {
            *unit = ch;
        }
        data.szTip = tip;
        if unsafe { Shell_NotifyIconW(NIM_ADD, &data) } != 0 {
            data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            self.icon_live
                .set(unsafe { Shell_NotifyIconW(NIM_SETVERSION, &data) } != 0);
            if !self.icon_live.get() {
                unsafe { Shell_NotifyIconW(NIM_DELETE, &data) };
            }
        }
    }

    fn remove_icon(&self) {
        if self.icon_live.replace(false) {
            unsafe { Shell_NotifyIconW(NIM_DELETE, &self.icon_data()) };
        }
    }

    fn hide(&self) -> bool {
        if !self.enabled.get() || !self.icon_live.get() {
            return false;
        }
        // Explorer may have exited before broadcasting TaskbarCreated.
        if unsafe { Shell_NotifyIconW(NIM_MODIFY, &self.icon_data()) } == 0 {
            self.remove_icon();
            return false;
        }
        self.hidden.set(true);
        self.ctx
            .send_viewport_cmd(egui::ViewportCommand::Visible(false));
        unsafe { ShowWindow(self.hwnd, SW_HIDE) };
        true
    }

    fn restore(&self, activate: bool) {
        self.hidden.set(false);
        self.ctx
            .send_viewport_cmd(egui::ViewportCommand::Visible(true));
        unsafe {
            if activate && IsIconic(self.hwnd) != 0 {
                ShowWindow(self.hwnd, SW_RESTORE);
            } else if IsWindowVisible(self.hwnd) == 0 {
                ShowWindow(
                    self.hwnd,
                    if activate { SW_SHOW } else { SW_SHOWNOACTIVATE },
                );
            }
            if activate {
                SetForegroundWindow(self.hwnd);
            }
        }
    }

    fn request_quit(&self) {
        self.quit_requested.set(true);
        if unsafe { PostMessageW(self.hwnd, WM_CLOSE, 0, 0) } == 0 {
            self.ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if self.hidden.get() {
            // eframe handles close requests on a redraw, which Windows does not
            // generate for a hidden window. Queue an explicit paint after WM_CLOSE.
            unsafe { PostMessageW(self.hwnd, WM_PAINT, 0, 0) };
        }
    }

    fn show_menu(&self, coordinates: WPARAM) {
        if self.menu_open.replace(true) {
            return;
        }
        let command = unsafe {
            let mut point = POINT {
                x: (coordinates as i16).into(),
                y: ((coordinates >> 16) as i16).into(),
            };
            if point.x == -1 && point.y == -1 {
                GetCursorPos(&mut point);
            }
            let menu = CreatePopupMenu();
            let mut selected = 0;
            if !menu.is_null() {
                let open: Vec<u16> = crate::edition::label(crate::i18n::tr("Открыть noCensorSpeak")).encode_utf16().chain([0]).collect();
                let quit: Vec<u16> = crate::i18n::tr("Выйти").encode_utf16().chain([0]).collect();
                if AppendMenuW(menu, MF_STRING, OPEN as usize, open.as_ptr()) != 0
                    && AppendMenuW(menu, MF_STRING, QUIT as usize, quit.as_ptr()) != 0
                {
                    SetMenuDefaultItem(menu, OPEN as u32, 0);
                    SetForegroundWindow(self.hwnd);
                    let alignment = if GetSystemMetrics(SM_MENUDROPALIGNMENT) != 0 {
                        TPM_RIGHTALIGN
                    } else {
                        TPM_LEFTALIGN
                    };
                    selected = TrackPopupMenu(
                        menu,
                        TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON | alignment,
                        point.x,
                        point.y,
                        0,
                        self.hwnd,
                        ptr::null(),
                    );
                    // Let Windows dismiss and re-open the tray menu on subsequent clicks.
                    PostMessageW(self.hwnd, WM_NULL, 0, 0);
                }
                DestroyMenu(menu);
            }
            selected
        };
        self.menu_open.set(false);
        if self.icon_live.get() {
            match command {
                OPEN => self.restore(true),
                QUIT => self.request_quit(),
                _ => unsafe {
                    Shell_NotifyIconW(NIM_SETFOCUS, &self.icon_data());
                },
            }
        }
    }

    fn detach(&self, destroying: bool) {
        self.enabled.set(false);
        self.close_wake.lock().unwrap().hwnd = 0;
        let subclass_ref = ptr::from_ref(self);
        if self.attached.get() {
            let removed = unsafe {
                RemoveWindowSubclass(self.hwnd, Some(window_proc), subclass_ref as usize)
            };
            if removed != 0 || destroying {
                self.attached.set(false);
                // Release the reference owned by the subclass exactly once.
                unsafe { Rc::decrement_strong_count(subclass_ref) };
            }
        }
        self.remove_icon();
    }
}

impl Drop for State {
    fn drop(&mut self) {
        unsafe { DestroyIcon(self.icon) };
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    subclass_id: usize,
    _: usize,
) -> LRESULT {
    let subclass_ref = subclass_id as *const State;
    // Win32 owns one Rc reference until detach. Keep this invocation alive across
    // nested messages, which may destroy the window and release that reference.
    let state = unsafe {
        Rc::increment_strong_count(subclass_ref);
        Rc::from_raw(subclass_ref)
    };
    match message {
        WM_NCDESTROY => state.detach(true),
        WM_CLOSE => {
            if !state.quit_requested.get() && state.hide() {
                return 0;
            }
        }
        WM_TRAY_ICON => {
            if state.icon_live.get() && (lparam as u32 >> 16) == ICON_ID {
                match lparam as u16 as u32 {
                    NIN_SELECT | NIN_KEYSELECT | WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                        state.restore(true);
                    }
                    WM_CONTEXTMENU => state.show_menu(wparam),
                    _ => {}
                }
            }
            return 0;
        }
        _ if message == state.taskbar_created && state.enabled.get() => {
            state.icon_live.set(false);
            state.add_icon();
            if state.hidden.get() && !state.icon_live.get() {
                state.restore(false);
            }
        }
        _ if message == state.close_message => {
            let pending = std::mem::take(&mut state.close_wake.lock().unwrap().pending);
            if pending {
                state.request_quit();
            }
            return 0;
        }
        _ => {}
    }
    unsafe { DefSubclassProc(hwnd, message, wparam, lparam) }
}
