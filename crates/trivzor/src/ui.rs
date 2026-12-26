use crate::localization::Localized;
use crate::preferences::{Choice, Setting};
use crate::snapshot::wide;
use crate::subscription::{Read, Subscription, permission_failure};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};
use std::{io, ptr};
use trivzor_core::{Activity, Observation};
use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WAIT_FAILED, WAIT_OBJECT_0,
    WAIT_TIMEOUT, WPARAM,
};
use windows_sys::Win32::Graphics::Dwm::{
    DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR, DwmSetWindowAttribute,
};
use windows_sys::Win32::Graphics::Gdi::{
    COLOR_WINDOW, CreateFontW, CreateSolidBrush, DEFAULT_GUI_FONT, DT_CALCRECT, DT_CENTER,
    DT_END_ELLIPSIS, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, DeleteObject, DrawFocusRect,
    DrawTextW, FillRect, FrameRect, GetStockObject, HBRUSH, HDC, HFONT, InvalidateRect, RestoreDC,
    SaveDC, SelectObject, SetBkColor, SetBkMode, SetTextColor, TRANSPARENT,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_ALL_SESSIONS, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, INFINITE, OpenProcessToken};
use windows_sys::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
use windows_sys::Win32::UI::Controls::{
    DRAWITEMSTRUCT, ODS_DISABLED, ODS_FOCUS, ODS_NOFOCUSRECT, ODS_SELECTED, ODT_BUTTON,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION,
    NIN_SELECT, NOTIFYICON_VERSION_4, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const HISTORY_LIMIT: usize = 24;
const BATCH_LIMIT: usize = 32;
const CONTENT_ID: i32 = 1;
const HEADING_ID: i32 = 2;
const FOOTER_ID: i32 = 3;
const STATUS_ID: i32 = 4;
const METRIC_LABELS: [i32; 3] = [20, 22, 24];
const METRIC_VALUES: [i32; 3] = [21, 23, 25];
// Winuser.h static styles: SS_CENTER | SS_CENTERIMAGE | SS_ENDELLIPSIS.
// Keep the existing narrow windows-sys feature set (SystemServices not enabled).
const METRIC_STATIC_STYLE: u32 = 0x0001 | 0x0200 | 0x4000;
const THEME_ID: i32 = 6;
const LANGUAGE_ID: i32 = 7;
const NAV_START: i32 = 10;
// Standard EDIT control message (Winuser.h); not exposed by our bindings.
const EDIT_SET_MARGINS: u32 = 0x00d3;
const NAV_LABELS: [&str; 4] = ["Overview", "Activity", "History", "Coverage & Health"];
const NAV_LABELS_RU: [&str; 4] = ["Обзор", "Активность", "История", "Покрытие и состояние"];

fn metric_labels() -> [&'static str; 3] {
    [
        crate::tr!("Live observations", "Наблюдения"),
        crate::tr!("Rejected records", "Отклонено"),
        crate::tr!("Interruptions", "Прерывания"),
    ]
}

fn metric_ids() -> impl Iterator<Item = i32> {
    METRIC_LABELS.into_iter().chain(METRIC_VALUES)
}

fn nav_label(index: usize) -> &'static str {
    match crate::localization::current() {
        crate::localization::Language::English => NAV_LABELS[index],
        crate::localization::Language::Russian => NAV_LABELS_RU[index],
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Overview,
    Activity,
    History,
    Coverage,
}

impl Page {
    fn from_command(id: i32) -> Option<Self> {
        match id - NAV_START {
            0 => Some(Self::Overview),
            1 => Some(Self::Activity),
            2 => Some(Self::History),
            3 => Some(Self::Coverage),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        nav_label(self as usize)
    }
}
// RT_GROUP_ICON resource ID shared with build.rs.
const APP_ICON_ID: usize = 101;
const TRAY_ICON_ID: usize = 102;
const TRAY_CALLBACK: u32 = WM_APP + 1;
const TRAY_ID: u32 = 1;
// Shell API: NIN_KEYSELECT is NIN_SELECT | NINF_KEY (0x1).
const NIN_KEYSELECT: u32 = NIN_SELECT | 1;
const SESSION_REFRESH_INTERVAL: Duration = Duration::from_secs(2);
const SESSION_QUERY_TIMEOUT: Duration = Duration::from_secs(10);

thread_local! {
    // Only the owning window thread uses this coalesced, untrusted hint.
    static SESSION_HINT: Cell<bool> = const { Cell::new(false) };
    static PAGE: Cell<Page> = const { Cell::new(Page::Overview) };
    static TASKBAR_CREATED: Cell<u32> = const { Cell::new(0) };
    static TRAY_RESTART: Cell<bool> = const { Cell::new(false) };
    static TRAY_OPEN: Cell<bool> = const { Cell::new(false) };
    static APPEARANCE_DIRTY: Cell<bool> = const { Cell::new(false) };
    static LANGUAGE_DIRTY: Cell<bool> = const { Cell::new(false) };
    static DPI_DIRTY: Cell<bool> = const { Cell::new(false) };
    static THEMES: RefCell<HashMap<usize, Appearance>> = RefCell::new(HashMap::new());
}
const RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(15),
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

impl Theme {
    fn next(self) -> Self {
        match self {
            Self::System => Self::Light,
            Self::Light => Self::Dark,
            Self::Dark => Self::System,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::System => crate::tr!("Theme: System", "Тема: системная"),
            Self::Light => crate::tr!("Theme: Light", "Тема: светлая"),
            Self::Dark => crate::tr!("Theme: Dark", "Тема: тёмная"),
        }
    }
}

const fn rgb(r: u32, g: u32, b: u32) -> u32 {
    r | (g << 8) | (b << 16)
}

#[derive(Clone, Copy)]
struct Colors {
    canvas: u32,
    panel: u32,
    text: u32,
    accent: u32,
}

fn colors(theme: Theme) -> Option<Colors> {
    match theme {
        Theme::System => None,
        Theme::Light => Some(Colors {
            canvas: rgb(0xf3, 0xf6, 0xf8),
            panel: rgb(0xff, 0xff, 0xff),
            text: rgb(0x17, 0x28, 0x32),
            accent: rgb(0x13, 0x7f, 0x76),
        }),
        Theme::Dark => Some(Colors {
            canvas: rgb(0x11, 0x1c, 0x26),
            panel: rgb(0x1c, 0x2b, 0x36),
            text: rgb(0xe7, 0xef, 0xf3),
            accent: rgb(0x4d, 0xc9, 0xbb),
        }),
    }
}

fn contrast_required() -> bool {
    let mut contrast = HIGHCONTRASTW {
        cbSize: std::mem::size_of::<HIGHCONTRASTW>() as u32,
        ..Default::default()
    };
    // SAFETY: documented system read-only query, initialized output structure.
    // Unknown query result retains native system colors.
    unsafe {
        SystemParametersInfoW(
            SPI_GETHIGHCONTRAST,
            contrast.cbSize,
            (&mut contrast as *mut HIGHCONTRASTW).cast(),
            0,
        ) == 0
            || contrast.dwFlags & HCF_HIGHCONTRASTON != 0
    }
}

struct Palette {
    colors: Colors,
    canvas: HBRUSH,
    panel: HBRUSH,
    accent: HBRUSH,
}

impl Drop for Palette {
    fn drop(&mut self) {
        // SAFETY: owned brushes, used only during synchronous native paint.
        unsafe {
            if !self.canvas.is_null() {
                DeleteObject(self.canvas);
            }
            if !self.panel.is_null() {
                DeleteObject(self.panel);
            }
            if !self.accent.is_null() {
                DeleteObject(self.accent);
            }
        }
    }
}

impl Palette {
    fn new(colors: Colors) -> Option<Self> {
        // SAFETY: scalar RGB inputs, returned brushes owned by this palette.
        let result = unsafe {
            Self {
                colors,
                canvas: CreateSolidBrush(colors.canvas),
                panel: CreateSolidBrush(colors.panel),
                accent: CreateSolidBrush(colors.accent),
            }
        };
        if result.canvas.is_null() || result.panel.is_null() || result.accent.is_null() {
            None
        } else {
            Some(result)
        }
    }
}

#[derive(Default)]
struct Appearance {
    choice: Theme,
    palette: Option<Palette>,
    persist: bool,
    language: Choice,
    theme_save_failed: bool,
    language_save_failed: bool,
}

impl Appearance {
    fn load(persist: bool) -> Self {
        if !persist {
            return Self::default();
        }
        let theme = crate::preferences::read(Setting::Theme);
        let theme_save_failed = theme.is_err();
        let choice = match theme.unwrap_or_default() {
            Choice::System => Theme::System,
            Choice::First => Theme::Light,
            Choice::Second => Theme::Dark,
        };
        let mut state = Self {
            choice,
            language: Choice::from_language(crate::localization::selected()),
            persist,
            theme_save_failed,
            language_save_failed: crate::preferences::read(Setting::Language).is_err(),
            ..Self::default()
        };
        state.refresh();
        state
    }

    fn language_label(&self) -> &'static str {
        match self.language {
            Choice::System => crate::tr!("Language: System", "Язык: системный"),
            Choice::First => crate::tr!("Language: English", "Язык: английский"),
            Choice::Second => crate::tr!("Language: Russian", "Язык: русский"),
        }
    }

    fn refresh(&mut self) {
        self.palette = if contrast_required() {
            None
        } else {
            colors(self.choice).and_then(Palette::new)
        };
    }

    fn label(&self) -> String {
        if self.choice != Theme::System && self.palette.is_none() {
            crate::tr!("Theme: System (fallback)", "Тема: системная (резерв)").to_owned()
        } else {
            self.choice.label().to_owned()
        }
    }
}

fn theme_button_ids() -> [i32; 6] {
    [
        NAV_START,
        NAV_START + 1,
        NAV_START + 2,
        NAV_START + 3,
        THEME_ID,
        LANGUAGE_ID,
    ]
}

fn theme_caption(top: HWND, colors: Option<Colors>) -> bool {
    // Windows 11 documented caption attributes; unsupported systems keep their
    // native frame. Never alter global appearance or use private DWM ordinals.
    let set = |attribute: u32, color: u32| {
        // SAFETY: own top-level HWND and a live COLORREF scalar.
        unsafe {
            DwmSetWindowAttribute(
                top,
                attribute,
                ptr::from_ref(&color).cast(),
                std::mem::size_of::<u32>() as u32,
            ) >= 0
        }
    };
    let (background, text) = colors.map_or((u32::MAX, u32::MAX), |c| (c.canvas, c.text));
    let bg = set(DWMWA_CAPTION_COLOR as u32, background);
    let fg = set(DWMWA_TEXT_COLOR as u32, text);
    if !bg || !fg {
        let _ = set(DWMWA_CAPTION_COLOR as u32, u32::MAX);
        let _ = set(DWMWA_TEXT_COLOR as u32, u32::MAX);
    }
    bg && fg
}

fn theme_buttons(top: HWND, themed: bool) {
    // Native BUTTON handles, labels and notification routes are unchanged.
    // System/high-contrast mode restores standard native pushbutton painting.
    let style = if themed { BS_OWNERDRAW } else { BS_PUSHBUTTON };
    for id in theme_button_ids() {
        // SAFETY: own same-thread child, documented button style message.
        unsafe {
            let child = GetDlgItem(top, id);
            if !child.is_null() {
                SendMessageW(child, BM_SETSTYLE, (style | BS_MULTILINE) as usize, 1);
                InvalidateRect(child, ptr::null(), 1);
            }
        }
    }
}

fn paint_button(top: HWND, item: &DRAWITEMSTRUCT) -> Option<LRESULT> {
    let id = i32::try_from(item.CtlID).ok()?;
    if item.CtlType != ODT_BUTTON
        || !theme_button_ids().contains(&id)
        || item.hDC.is_null()
        || item.hwndItem.is_null()
        || item.rcItem.right <= item.rcItem.left
        || item.rcItem.bottom <= item.rcItem.top
    {
        return None;
    }
    let mut label = [0u16; 128];
    // SAFETY: verify own native child before bounded text/font queries; no
    // palette borrow is held across synchronous window calls.
    let (len, font) = unsafe {
        if GetDlgItem(top, id) != item.hwndItem {
            return None;
        }
        (
            GetWindowTextW(item.hwndItem, label.as_mut_ptr(), label.len() as i32),
            SendMessageW(item.hwndItem, WM_GETFONT, 0, 0),
        )
    };
    if len <= 0 || len as usize >= label.len() - 1 {
        return None;
    }
    let active = Page::from_command(id).is_some() && label[0] == u16::from(b'>');
    let disabled = item.itemState & ODS_DISABLED != 0;
    let pressed = !disabled && item.itemState & ODS_SELECTED != 0;
    let focused = item.itemState & ODS_FOCUS != 0 && item.itemState & ODS_NOFOCUSRECT == 0;
    let pad = crate::dpi::px(4, crate::dpi::current(top)).max(1);
    THEMES.with(|themes| {
        let themes = themes.borrow();
        let palette = themes.get(&(top as usize))?.palette.as_ref()?;
        // SAFETY: callback-borrowed drawing DC, owned brushes, bounded text.
        // Save/restore the DC, including the borrowed native control font.
        unsafe {
            let saved = SaveDC(item.hDC);
            if saved == 0 {
                return None;
            }
            FillRect(item.hDC, &item.rcItem, palette.panel);
            if active || pressed {
                FrameRect(item.hDC, &item.rcItem, palette.accent);
            }
            if font != 0 {
                SelectObject(item.hDC, font as _);
            }
            SetBkMode(item.hDC, TRANSPARENT as i32);
            SetTextColor(
                item.hDC,
                if disabled {
                    if palette.colors.canvas == rgb(0x11, 0x1c, 0x26) {
                        rgb(0x9b, 0xae, 0xbe)
                    } else {
                        rgb(0x60, 0x6a, 0x72)
                    }
                } else if active || pressed {
                    palette.colors.accent
                } else {
                    palette.colors.text
                },
            );
            let mut inner = item.rcItem;
            if inner.right - inner.left > pad * 2 && inner.bottom - inner.top > pad * 2 {
                inner.left += pad;
                inner.right -= pad;
                inner.top += pad;
                inner.bottom -= pad;
            }
            let mut text_rect = inner;
            let mut measured = inner;
            // Keep the native multiline label behavior when the wrapped
            // text fits. Otherwise use a centered, bounded ellipsis.
            let wrapped_height = DrawTextW(
                item.hDC,
                label.as_ptr(),
                len,
                &mut measured,
                DT_CALCRECT | DT_CENTER | DT_WORDBREAK,
            );
            let available_height = inner.bottom - inner.top;
            let flags = if wrapped_height > 0
                && wrapped_height <= available_height
                && measured.right - measured.left <= inner.right - inner.left
            {
                text_rect.top += (available_height - wrapped_height) / 2;
                DT_CENTER | DT_WORDBREAK | DT_END_ELLIPSIS
            } else {
                DT_CENTER | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS
            };
            DrawTextW(item.hDC, label.as_ptr(), len, &mut text_rect, flags);
            if focused {
                DrawFocusRect(item.hDC, &inner);
            }
            RestoreDC(item.hDC, saved);
        }
        Some(1)
    })
}

fn repaint_theme(top: HWND, cycle: bool) {
    let appearance = THEMES.with(|themes| {
        let mut themes = themes.borrow_mut();
        let state = themes.get_mut(&(top as usize))?;
        if cycle {
            state.choice = state.choice.next();
            if state.persist {
                let choice = match state.choice {
                    Theme::System => Choice::System,
                    Theme::Light => Choice::First,
                    Theme::Dark => Choice::Second,
                };
                state.theme_save_failed = crate::preferences::save(Setting::Theme, choice).is_err();
            }
            APPEARANCE_DIRTY.set(true);
        }
        state.refresh();
        Some((
            state.label(),
            state.palette.as_ref().map(|palette| palette.colors),
        ))
    });
    if let Some((label, colors)) = appearance {
        let _ = theme_caption(top, colors);
        theme_buttons(top, colors.is_some());
        // SAFETY: native owned child and top-level window on this thread.
        // Do not hold the map borrow while calling window functions.
        unsafe {
            let button = GetDlgItem(top, THEME_ID);
            if !button.is_null() {
                let _ = set_child_text(button, &label);
            }
            InvalidateRect(top, ptr::null(), 1);
            for id in [HEADING_ID, STATUS_ID, CONTENT_ID, FOOTER_ID]
                .into_iter()
                .chain(metric_ids())
            {
                let child = GetDlgItem(top, id);
                if !child.is_null() {
                    InvalidateRect(child, ptr::null(), 1);
                }
            }
        }
    }
}

fn change_language(top: HWND) {
    let choice = THEMES.with(|themes| {
        let mut themes = themes.borrow_mut();
        let state = themes.get_mut(&(top as usize))?;
        state.language = state.language.next();
        if state.persist {
            state.language_save_failed =
                crate::preferences::save(Setting::Language, state.language).is_err();
        }
        Some(state.language)
    });
    if let Some(choice) = choice {
        crate::localization::initialize(choice.language());
        LANGUAGE_DIRTY.set(true);
        APPEARANCE_DIRTY.set(true);
    }
}

fn preference_status(top: HWND) -> &'static str {
    THEMES.with(|themes| {
        let themes = themes.borrow();
        match themes.get(&(top as usize)) {
            Some(state) if state.theme_save_failed || state.language_save_failed => {
                crate::tr!(" | Preferences unavailable", " | Настройки недоступны")
            }
            _ => "",
        }
    })
}

fn paint_background(top: HWND, dc: HDC) -> Option<LRESULT> {
    THEMES.with(|themes| {
        let themes = themes.borrow();
        let palette = themes.get(&(top as usize))?.palette.as_ref()?;
        let mut rect = RECT::default();
        // SAFETY: synchronous WM_ERASEBKGND device context, owned brush.
        unsafe {
            if GetClientRect(top, &mut rect) == 0 {
                return None;
            }
            Some((FillRect(dc, &rect, palette.canvas) != 0) as LRESULT)
        }
    })
}

fn paint_control(top: HWND, child: HWND, dc: HDC) -> Option<LRESULT> {
    // SAFETY: child handle passed by synchronous WM_CTLCOLOR* message.
    let id = unsafe { GetDlgCtrlID(child) };
    let metric = metric_ids().any(|metric_id| id == metric_id);
    if !metric && ![HEADING_ID, STATUS_ID, CONTENT_ID, FOOTER_ID].contains(&id) {
        return None;
    }
    THEMES.with(|themes| {
        let themes = themes.borrow();
        let palette = themes.get(&(top as usize))?.palette.as_ref()?;
        let panel = metric || matches!(id, STATUS_ID | CONTENT_ID);
        let background = if panel {
            palette.colors.panel
        } else {
            palette.colors.canvas
        };
        let foreground = if id == HEADING_ID {
            palette.colors.accent
        } else {
            palette.colors.text
        };
        // SAFETY: borrowed synchronous DC; brushes live until theme refresh
        // or owning window destruction. Native EDIT retains selection/caret.
        unsafe {
            SetTextColor(dc, foreground);
            SetBkColor(dc, background);
        }
        Some(if panel { palette.panel } else { palette.canvas } as LRESULT)
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Elevation {
    Standard,
    Elevated,
    Unknown,
}

impl Elevation {
    fn label(self) -> &'static str {
        match self {
            Self::Standard => crate::tr!("Standard (not elevated)", "Обычный запуск"),
            Self::Elevated => crate::tr!("Elevated (administrator)", "Администратор"),
            Self::Unknown => crate::tr!("Elevation unknown", "Права неизвестны"),
        }
    }

    fn from_query(success: bool, length: u32, elevated: u32) -> Self {
        if !success || length != std::mem::size_of::<TOKEN_ELEVATION>() as u32 {
            Self::Unknown
        } else if elevated == 0 {
            Self::Standard
        } else {
            Self::Elevated
        }
    }

    fn current() -> Self {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: current process pseudo-handle; request only TOKEN_QUERY.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
            || token.is_null()
        {
            return Self::Unknown;
        }
        let mut value = TOKEN_ELEVATION::default();
        let mut length = 0;
        // SAFETY: live token, correctly sized initialized output, no mutation
        // of privileges. Close only the actual owned token, not the pseudo-handle.
        let success = unsafe {
            let success = GetTokenInformation(
                token,
                TokenElevation,
                (&mut value as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut length,
            ) != 0;
            CloseHandle(token);
            success
        };
        Self::from_query(success, length, value.TokenIsElevated)
    }
}

// Native STATIC and BUTTON controls interpret ampersands as mnemonic prefixes.
fn caption_text(text: &str) -> String {
    text.replace('&', "&&")
}

fn footer_text(elevation: Elevation, tray_available: bool) -> String {
    let tray = if tray_available {
        crate::tr!("Tray registered", "Трей зарегистрирован")
    } else {
        crate::tr!("Tray unavailable", "Трей недоступен")
    };
    crate::trf!(
        "Portable | {} | No service | {tray} | v{}",
        "Portable | {} | Нет службы | {tray} | v{}",
        elevation.label(),
        env!("CARGO_PKG_VERSION")
    )
}

struct Window {
    instance: HINSTANCE,
    class: Vec<u16>,
    top: HWND,
    content: HWND,
    session_notifications: bool,
    heading_font: HFONT,
    body_font: HFONT,
    dpi: u32,
    elevation: Elevation,
    tray: Option<Tray>,
}

impl Drop for Window {
    fn drop(&mut self) {
        // SAFETY: this window and its class belong to the current thread. Destroy
        // the parent (which destroys its child) before unregistering the class.
        // Remove the notification icon before destroying its owning HWND.
        self.tray = None;
        unsafe {
            if !self.top.is_null() && IsWindow(self.top) != 0 {
                if self.session_notifications {
                    WTSUnRegisterSessionNotification(self.top);
                }
                DestroyWindow(self.top);
            }
            UnregisterClassW(self.class.as_ptr(), self.instance);
            if !self.heading_font.is_null() {
                DeleteObject(self.heading_font);
            }
            if !self.body_font.is_null() {
                DeleteObject(self.body_font);
            }
        }
        THEMES.with(|themes| themes.borrow_mut().remove(&(self.top as usize)));
    }
}

fn resize(top: HWND) {
    let mut bounds = RECT::default();
    let dpi = crate::dpi::current(top);
    let s = |value| crate::dpi::px(value, dpi);
    // SAFETY: all controls are children of the live same-thread window.
    unsafe {
        if GetClientRect(top, &mut bounds) == 0 {
            return;
        }
        let width = bounds.right - bounds.left;
        let height = bounds.bottom - bounds.top;
        let nav_width = s(180).min((width / 3).max(0));
        let left = nav_width + s(24);
        let body_width = (width - left - s(12)).max(0);
        let move_child = |id, x, y, w: i32, h: i32| {
            let child = GetDlgItem(top, id);
            if !child.is_null() {
                MoveWindow(child, x, y, w.max(0), h.max(0), 1);
            }
        };
        move_child(HEADING_ID, left, s(12), body_width, s(32));
        move_child(STATUS_ID, left, s(48), body_width, s(64));
        for index in 0..NAV_LABELS.len() {
            move_child(
                NAV_START + index as i32,
                s(12),
                s(12 + index as i32 * 38),
                nav_width,
                s(32),
            );
        }
        move_child(THEME_ID, s(12), s(180), nav_width, s(40));
        move_child(LANGUAGE_ID, s(12), s(226), nav_width, s(40));
        let gap = s(8);
        let available = (body_width - gap * 2).max(0);
        for index in 0..3 {
            let start = available * index as i32 / 3;
            let end = available * (index as i32 + 1) / 3;
            let x = left + start + gap * index as i32;
            move_child(METRIC_LABELS[index], x, s(116), end - start, s(24));
            move_child(METRIC_VALUES[index], x, s(140), end - start, s(40));
        }
        move_child(CONTENT_ID, left, s(188), body_width, height - s(238));
        move_child(
            FOOTER_ID,
            s(12),
            (height - s(42)).max(0),
            width - s(24),
            s(36),
        );
    }
}

fn child_control(
    top: HWND,
    instance: HINSTANCE,
    class: &str,
    text: &str,
    id: i32,
    style: u32,
    extended: u32,
) -> io::Result<HWND> {
    let class = wide(class);
    let text = wide(text);
    // SAFETY: predefined class, live parent and module, NUL-terminated strings.
    let child = unsafe {
        CreateWindowExW(
            extended,
            class.as_ptr(),
            text.as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            0,
            0,
            0,
            0,
            top,
            id as usize as _,
            instance,
            ptr::null(),
        )
    };
    if child.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: stock shared GUI font; child belongs to current thread.
    unsafe {
        let font = GetStockObject(DEFAULT_GUI_FONT);
        if !font.is_null() {
            SendMessageW(child, WM_SETFONT, font as usize, 1);
        }
    }
    Ok(child)
}

fn set_child_text(child: HWND, text: &str) -> io::Result<()> {
    let text = wide(text);
    // SAFETY: same-thread live child; UTF-16 input valid throughout call.
    if unsafe { SetWindowTextW(child, text.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

unsafe extern "system" fn window_proc(
    top: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if message != 0 && message == TASKBAR_CREATED.get() {
        TRAY_RESTART.set(true);
        return 0;
    }
    match message {
        TRAY_CALLBACK => {
            // Version 4 notification: only a harmless local restore hint.
            if tray_activation(lparam) {
                TRAY_OPEN.set(true);
            }
            0
        }
        WM_SIZE => {
            resize(top);
            0
        }
        WM_DPICHANGED if lparam != 0 => {
            // SAFETY: Windows supplies a suggested physical screen RECT.
            // Copy it before any reentrant window call.
            let suggested = unsafe { *(lparam as *const RECT) };
            let width = suggested.right.saturating_sub(suggested.left);
            let height = suggested.bottom.saturating_sub(suggested.top);
            if width > 0 && height > 0 {
                // SAFETY: own live window; preserve z-order and activation.
                unsafe {
                    SetWindowPos(
                        top,
                        ptr::null_mut(),
                        suggested.left,
                        suggested.top,
                        width,
                        height,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
            }
            DPI_DIRTY.set(true);
            0
        }
        WM_ERASEBKGND => paint_background(top, wparam as HDC)
            // SAFETY: untouched original message on fallback.
            .unwrap_or_else(|| unsafe { DefWindowProcW(top, message, wparam, lparam) }),
        WM_DRAWITEM if lparam != 0 => {
            // SAFETY: documented synchronous WM_DRAWITEM supplies this
            // structure. Copy before any native child or DC calls.
            let item = unsafe { *(lparam as *const DRAWITEMSTRUCT) };
            paint_button(top, &item)
                .unwrap_or_else(|| unsafe { DefWindowProcW(top, message, wparam, lparam) })
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT => {
            paint_control(top, lparam as HWND, wparam as HDC)
                // SAFETY: untouched original message on fallback.
                .unwrap_or_else(|| unsafe { DefWindowProcW(top, message, wparam, lparam) })
        }
        WM_SETTINGCHANGE | WM_SYSCOLORCHANGE | WM_THEMECHANGED => {
            repaint_theme(top, false);
            // SAFETY: preserve native system handling of theme notifications.
            unsafe { DefWindowProcW(top, message, wparam, lparam) }
        }
        WM_GETMINMAXINFO if lparam != 0 => {
            // SAFETY: for this system message Windows supplies writable MINMAXINFO.
            let limits = unsafe { &mut *(lparam as *mut MINMAXINFO) };
            let dpi = crate::dpi::current(top);
            limits.ptMinTrackSize.x = limits.ptMinTrackSize.x.max(crate::dpi::px(680, dpi));
            limits.ptMinTrackSize.y = limits.ptMinTrackSize.y.max(crate::dpi::px(460, dpi));
            0
        }
        WM_COMMAND => {
            let id = (wparam & 0xffff) as i32;
            // Accept only a button notification from our own child.
            if id == THEME_ID || id == LANGUAGE_ID {
                // SAFETY: accept only our live native button notification.
                let child = unsafe { GetDlgItem(top, id) };
                if !child.is_null() && lparam == child as LPARAM && (wparam >> 16) == 0 {
                    if id == THEME_ID {
                        repaint_theme(top, true);
                    } else {
                        change_language(top);
                    }
                }
            } else if let Some(page) = Page::from_command(id) {
                // SAFETY: Windows supplied live top-level window; no dereference of lparam.
                let child = unsafe { GetDlgItem(top, id) };
                if !child.is_null() && lparam == child as LPARAM && (wparam >> 16) == 0 {
                    PAGE.set(page);
                }
            }
            0
        }
        WM_WTSSESSION_CHANGE => {
            // Never interpret the sender, session ID or reported transition as
            // evidence. Only request a fresh bounded local WTS sample.
            if matches!(wparam, 1..=6 | 9) {
                SESSION_HINT.set(true);
            }
            0
        }
        WM_CLOSE | WM_DESTROY => {
            // SAFETY: posts WM_QUIT to the current window thread; no borrowed state.
            unsafe { PostQuitMessage(0) };
            0
        }
        // SAFETY: forward the untouched callback arguments to the default procedure.
        _ => unsafe { DefWindowProcW(top, message, wparam, lparam) },
    }
}

fn resource_icon(instance: HINSTANCE, id: usize, width: i32, height: i32) -> io::Result<HICON> {
    // SAFETY: current executable module and ordinal resource ID; LR_SHARED
    // returns system-managed icon handles valid for the registered window class.
    let icon = unsafe {
        LoadImageW(
            instance,
            id as *const u16,
            IMAGE_ICON,
            width,
            height,
            LR_SHARED,
        )
    };
    if !icon.is_null() {
        return Ok(icon);
    }
    // Unit-test executables do not necessarily receive binary-only linker args.
    #[cfg(test)]
    {
        // SAFETY: predefined shared system icon; no owned resource to destroy.
        let fallback = unsafe {
            LoadImageW(
                ptr::null_mut(),
                if id == TRAY_ICON_ID {
                    IDI_WARNING
                } else {
                    IDI_APPLICATION
                },
                IMAGE_ICON,
                width,
                height,
                LR_SHARED,
            )
        };
        if !fallback.is_null() {
            return Ok(fallback);
        }
    }
    Err(io::Error::last_os_error())
}

fn tray_activation(lparam: LPARAM) -> bool {
    let code = (lparam as u32) & 0xffff;
    let id = (lparam as u32) >> 16;
    id == TRAY_ID
        && matches!(
            code,
            NIN_SELECT | NIN_KEYSELECT | WM_LBUTTONUP | WM_CONTEXTMENU
        )
}

struct Tray {
    data: NOTIFYICONDATAW,
    registered: bool,
}

impl Tray {
    fn new(top: HWND, instance: HINSTANCE) -> io::Result<Self> {
        // SAFETY: system metrics have no pointer arguments.
        let (width, height) =
            unsafe { (GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON)) };
        let icon = resource_icon(instance, TRAY_ICON_ID, width, height)?;
        Ok(Self {
            data: NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: top,
                uID: TRAY_ID,
                uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_SHOWTIP,
                uCallbackMessage: TRAY_CALLBACK,
                hIcon: icon,
                ..Default::default()
            },
            registered: false,
        })
    }

    fn set_tooltip(&mut self, available: bool) {
        let text = if available {
            crate::tr!(
                "Trivzor | Portable | Coverage unknown | Open window to review or exit",
                "Trivzor | Portable | Покрытие неизвестно | Откройте окно для просмотра или выхода"
            )
        } else {
            crate::tr!(
                "Trivzor | Portable | Security subscription unavailable | Coverage incomplete",
                "Trivzor | Portable | Подписка Security недоступна | Покрытие неполное"
            )
        };
        self.data.szTip.fill(0);
        for (target, unit) in self
            .data
            .szTip
            .iter_mut()
            .take(127)
            .zip(text.encode_utf16())
        {
            *target = unit;
        }
    }

    fn register(&mut self, available: bool) -> bool {
        self.set_tooltip(available);
        // SAFETY: initialized data, live owner HWND and shared icon. No pointers retained by us.
        unsafe {
            if self.registered {
                Shell_NotifyIconW(NIM_DELETE, &self.data);
            }
            self.registered = Shell_NotifyIconW(NIM_ADD, &self.data) != 0;
            if self.registered {
                self.data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
                if Shell_NotifyIconW(NIM_SETVERSION, &self.data) == 0 {
                    Shell_NotifyIconW(NIM_DELETE, &self.data);
                    self.registered = false;
                }
            }
        }
        self.registered
    }

    fn update(&mut self, available: bool) -> bool {
        self.set_tooltip(available);
        // SAFETY: live registered icon data; no shell action if registration failed.
        if self.registered && unsafe { Shell_NotifyIconW(NIM_MODIFY, &self.data) } == 0 {
            // Do not assume the previous icon still exists; attempt removal and expose failure.
            unsafe { Shell_NotifyIconW(NIM_DELETE, &self.data) };
            self.registered = false;
        }
        self.registered
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        if self.registered {
            // SAFETY: the owner window and shared icon outlive this Tray.
            unsafe { Shell_NotifyIconW(NIM_DELETE, &self.data) };
        }
    }
}

impl Window {
    fn new() -> io::Result<Self> {
        PAGE.set(Page::Overview);
        #[cfg(not(test))]
        let class = wide("TrivzorM0Window");
        // Test windows can coexist on different threads in the same process.
        // Each fixture owns its registration; never unregister another fixture's class.
        #[cfg(test)]
        let class = {
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT_CLASS: AtomicU64 = AtomicU64::new(0);
            let id = NEXT_CLASS.fetch_add(1, Ordering::Relaxed);
            wide(&format!("TrivzorM0WindowTest{id}"))
        };
        // SAFETY: null requests the current executable module. The cursor is shared;
        // the encoded COLOR_WINDOW class background is managed by the system.
        let instance = unsafe { GetModuleHandleW(ptr::null()) };
        if instance.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: system icon size queries have no pointer arguments.
        let (large_width, large_height, small_width, small_height) = unsafe {
            (
                GetSystemMetrics(SM_CXICON),
                GetSystemMetrics(SM_CYICON),
                GetSystemMetrics(SM_CXSMICON),
                GetSystemMetrics(SM_CYSMICON),
            )
        };
        let large = resource_icon(instance, APP_ICON_ID, large_width, large_height)?;
        let small = resource_icon(instance, APP_ICON_ID, small_width, small_height)?;
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(window_proc),
            hInstance: instance,
            hIcon: large,
            hIconSm: small,
            lpszClassName: class.as_ptr(),
            hCursor: unsafe { LoadCursorW(ptr::null_mut(), IDC_ARROW) },
            hbrBackground: (COLOR_WINDOW as usize + 1) as _,
            ..Default::default()
        };
        // SAFETY: initialized class with a static callback and live NUL-terminated name.
        if unsafe { RegisterClassExW(&wc) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut window = Self {
            instance,
            class,
            top: ptr::null_mut(),
            content: ptr::null_mut(),
            session_notifications: false,
            heading_font: ptr::null_mut(),
            body_font: ptr::null_mut(),
            dpi: 0,
            elevation: Elevation::current(),
            tray: None,
        };
        let title = wide(crate::tr!(
            "Trivzor | Activity and coverage",
            "Trivzor | Активность и покрытие"
        ));
        // SAFETY: registered class, live title, valid module, no creation parameter.
        window.top = unsafe {
            CreateWindowExW(
                0,
                window.class.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPEDWINDOW,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                900,
                640,
                ptr::null_mut(),
                ptr::null_mut(),
                instance,
                ptr::null(),
            )
        };
        if window.top.is_null() {
            return Err(io::Error::last_os_error());
        }
        let dpi = crate::dpi::current(window.top);
        if dpi != 96 {
            // SAFETY: own hidden window; scale initial size in physical pixels.
            unsafe {
                SetWindowPos(
                    window.top,
                    ptr::null_mut(),
                    0,
                    0,
                    crate::dpi::px(900, dpi),
                    crate::dpi::px(640, dpi),
                    SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
        }
        for index in 0..NAV_LABELS.len() {
            let label = nav_label(index);
            child_control(
                window.top,
                instance,
                "BUTTON",
                &caption_text(label),
                NAV_START + index as i32,
                WS_TABSTOP | BS_PUSHBUTTON as u32 | BS_MULTILINE as u32,
                0,
            )?;
        }
        THEMES.with(|themes| {
            themes
                .borrow_mut()
                .insert(window.top as usize, Appearance::load(!cfg!(test)));
        });
        child_control(
            window.top,
            instance,
            "BUTTON",
            Theme::System.label(),
            THEME_ID,
            WS_TABSTOP | BS_PUSHBUTTON as u32,
            0,
        )?;
        let language_label =
            THEMES.with(|themes| themes.borrow()[&(window.top as usize)].language_label());
        child_control(
            window.top,
            instance,
            "BUTTON",
            language_label,
            LANGUAGE_ID,
            WS_TABSTOP | BS_PUSHBUTTON as u32 | BS_MULTILINE as u32,
            0,
        )?;
        child_control(
            window.top,
            instance,
            "STATIC",
            crate::tr!("trivzor | Overview", "trivzor | Обзор"),
            HEADING_ID,
            0,
            0,
        )?;
        child_control(
            window.top,
            instance,
            "STATIC",
            crate::tr!("Coverage unknown", "Покрытие неизвестно"),
            STATUS_ID,
            0,
            0,
        )?;
        for (index, label) in metric_labels().into_iter().enumerate() {
            child_control(
                window.top,
                instance,
                "STATIC",
                label,
                METRIC_LABELS[index],
                METRIC_STATIC_STYLE,
                0,
            )?;
            child_control(
                window.top,
                instance,
                "STATIC",
                "0",
                METRIC_VALUES[index],
                METRIC_STATIC_STYLE,
                0,
            )?;
        }
        child_control(
            window.top,
            instance,
            "STATIC",
            &footer_text(window.elevation, false),
            FOOTER_ID,
            0,
            0,
        )?;
        window.content = child_control(
            window.top,
            instance,
            "EDIT",
            "",
            CONTENT_ID,
            WS_TABSTOP
                | WS_VSCROLL
                | ES_MULTILINE as u32
                | ES_READONLY as u32
                | ES_AUTOVSCROLL as u32,
            WS_EX_CLIENTEDGE,
        )?;
        window.apply_dpi();
        repaint_theme(window.top, false);
        Ok(window)
    }

    fn apply_dpi(&mut self) {
        let dpi = crate::dpi::current(self.top);
        if self.dpi != dpi {
            self.dpi = dpi;
            let face = wide("Segoe UI");
            // SAFETY: owned native fonts, initialized dimensions and face.
            let (heading, body) = unsafe {
                (
                    CreateFontW(
                        -crate::dpi::px(22, dpi),
                        0,
                        0,
                        0,
                        600,
                        0,
                        0,
                        0,
                        1,
                        0,
                        0,
                        0,
                        0,
                        face.as_ptr(),
                    ),
                    CreateFontW(
                        -crate::dpi::px(14, dpi),
                        0,
                        0,
                        0,
                        400,
                        0,
                        0,
                        0,
                        1,
                        0,
                        0,
                        0,
                        0,
                        face.as_ptr(),
                    ),
                )
            };
            // SAFETY: own controls/fonts. Replace both only on successful
            // allocation. Release old fonts after every child has switched.
            unsafe {
                if !heading.is_null() && !body.is_null() {
                    SendMessageW(
                        GetDlgItem(self.top, HEADING_ID),
                        WM_SETFONT,
                        heading as usize,
                        1,
                    );
                    for id in (NAV_START..NAV_START + NAV_LABELS.len() as i32)
                        .chain([STATUS_ID, FOOTER_ID, CONTENT_ID, THEME_ID, LANGUAGE_ID])
                        .chain(METRIC_LABELS)
                    {
                        SendMessageW(GetDlgItem(self.top, id), WM_SETFONT, body as usize, 1);
                    }
                    for id in METRIC_VALUES {
                        SendMessageW(GetDlgItem(self.top, id), WM_SETFONT, heading as usize, 1);
                    }
                    if !self.heading_font.is_null() {
                        DeleteObject(self.heading_font);
                    }
                    if !self.body_font.is_null() {
                        DeleteObject(self.body_font);
                    }
                    self.heading_font = heading;
                    self.body_font = body;
                } else {
                    if !heading.is_null() {
                        DeleteObject(heading);
                    }
                    if !body.is_null() {
                        DeleteObject(body);
                    }
                }
                let margin = crate::dpi::px(8, dpi) as isize;
                SendMessageW(self.content, EDIT_SET_MARGINS, 3, margin | (margin << 16));
            }
        }
        resize(self.top);
    }

    fn init_tray(&mut self, available: bool) -> bool {
        let message = wide("TaskbarCreated");
        // SAFETY: live NUL-terminated registered message name.
        TASKBAR_CREATED.set(unsafe { RegisterWindowMessageW(message.as_ptr()) });
        if TASKBAR_CREATED.get() == 0 {
            return false;
        }
        TRAY_RESTART.set(false);
        TRAY_OPEN.set(false);
        self.tray = Tray::new(self.top, self.instance).ok();
        self.tray
            .as_mut()
            .is_some_and(|tray| tray.register(available))
    }

    fn update_tray(&mut self, available: bool, restart: bool) -> bool {
        self.tray.as_mut().is_some_and(|tray| {
            if restart {
                tray.register(available)
            } else {
                tray.update(available)
            }
        })
    }

    fn restore(&self) {
        // SAFETY: owner window is live; a shell hint cannot perform privileged actions.
        unsafe {
            ShowWindow(self.top, SW_RESTORE);
            SetForegroundWindow(self.top);
        }
    }

    fn register_session_notifications(&mut self) -> io::Result<()> {
        if self.session_notifications {
            return Ok(());
        }
        SESSION_HINT.set(false);
        // SAFETY: this live same-thread window is registered once; Drop
        // unregisters it before destroying it. No session mutation.
        if unsafe { WTSRegisterSessionNotification(self.top, NOTIFY_FOR_ALL_SESSIONS) } == 0 {
            return Err(io::Error::last_os_error());
        }
        self.session_notifications = true;
        Ok(())
    }

    fn set_text(&self, text: &str) -> io::Result<()> {
        set_child_text(self.content, text)
    }

    fn render(&self, view: &ActivityView, page: Page) -> io::Result<()> {
        // SAFETY: these native child controls are owned by this live window.
        let (heading, status) = unsafe {
            (
                GetDlgItem(self.top, HEADING_ID),
                GetDlgItem(self.top, STATUS_ID),
            )
        };
        set_child_text(
            heading,
            &caption_text(&format!("trivzor | {}", page.label())),
        )?;
        set_child_text(
            status,
            &crate::trf!(
                "Coverage unknown / incomplete\r\n{}",
                "Покрытие неизвестно / неполное\r\n{}",
                view.status
            ),
        )?;
        for (index, (label, value)) in metric_labels()
            .into_iter()
            .zip([view.observed, view.rejected, view.recovery.interruptions])
            .enumerate()
        {
            // SAFETY: owned native child controls, exact bounded IDs.
            let (label_child, value_child) = unsafe {
                (
                    GetDlgItem(self.top, METRIC_LABELS[index]),
                    GetDlgItem(self.top, METRIC_VALUES[index]),
                )
            };
            set_child_text(label_child, label)?;
            set_child_text(value_child, &value.to_string())?;
        }
        for index in 0..NAV_LABELS.len() {
            let label = nav_label(index);
            // SAFETY: owned native navigation button.
            let button = unsafe { GetDlgItem(self.top, NAV_START + index as i32) };
            let title = if index == page as usize {
                format!("> {label}")
            } else {
                label.to_owned()
            };
            set_child_text(button, &caption_text(&title))?;
        }
        // SAFETY: owned native footer control.
        let footer = unsafe { GetDlgItem(self.top, FOOTER_ID) };
        set_child_text(
            footer,
            &format!(
                "{}{}",
                footer_text(self.elevation, view.tray_available),
                preference_status(self.top)
            ),
        )?;
        let language_label =
            THEMES.with(|themes| themes.borrow()[&(self.top as usize)].language_label());
        // SAFETY: live owned native language button.
        set_child_text(unsafe { GetDlgItem(self.top, LANGUAGE_ID) }, language_label)?;
        self.set_text(&view.page_text(page))
    }

    fn refresh_language(&self) -> io::Result<()> {
        set_child_text(
            self.top,
            crate::tr!(
                "Trivzor | Activity and coverage",
                "Trivzor | Активность и покрытие"
            ),
        )?;
        repaint_theme(self.top, false);
        Ok(())
    }

    fn show(&self) {
        // SAFETY: live top-level window and child on the owning thread.
        unsafe {
            ShowWindow(self.top, SW_SHOW);
            SetFocus(GetDlgItem(self.top, NAV_START));
        }
    }
}

// A portable window has a finite recovery budget for its entire lifetime.
// Successful reopen does not reset the budget or erase previous gaps.
#[derive(Default)]
struct Recovery {
    interruptions: u64,
    attempts: usize,
    deadline: Option<Instant>,
}

impl Recovery {
    fn schedule(&mut self, now: Instant) -> Option<Duration> {
        let delay = RETRY_DELAYS.get(self.attempts).copied();
        self.deadline = delay.map(|value| now + value);
        delay
    }

    fn take_due(&mut self, now: Instant) -> bool {
        if self.deadline.is_some_and(|deadline| now >= deadline) {
            self.deadline = None;
            self.attempts += 1;
            true
        } else {
            false
        }
    }

    fn wait_timeout(&self, now: Instant, base: u32) -> u32 {
        self.deadline.map_or(base, |deadline| {
            let millis = deadline
                .saturating_duration_since(now)
                .as_millis()
                .clamp(1, 15_000) as u32;
            base.min(millis)
        })
    }
}

struct ActivityView {
    status: Localized,
    audit_status: Localized,
    admin_status: Localized,
    session_status: Localized,
    smb_status: Localized,
    consent_status: Localized,
    inventory_status: Localized,
    session_notification_status: Localized,
    startup_history: Localized,
    terminal_history: Localized,
    terminal_live: crate::terminal_live::Snapshot,
    tray_available: bool,
    health_events: [u64; 4],
    audit_stale: bool,
    recovery: Recovery,
    examined: u64,
    observed: u64,
    rejected: u64,
    last_rejection: Option<trivzor_core::ParseError>,
    recent: VecDeque<Observation>,
}

impl ActivityView {
    fn new(status: Localized) -> Self {
        Self {
            status,
            audit_status: crate::localized!(
                "Audit policy and event source: checking startup snapshot...",
                "Политика аудита и источник событий: проверка при запуске…"
            ),
            admin_status: crate::localized!(
                "Remote administration prerequisites: checking startup snapshot...",
                "Предпосылки удалённого администрирования: проверка при запуске…"
            ),
            session_status: crate::localized!(
                "RDP sessions: checking local sample...",
                "RDP-сеансы: проверка локальных данных…"
            ),
            smb_status: SessionKind::Smb.checking(),
            consent_status: SessionKind::Consent.checking(),
            inventory_status: SessionKind::Inventory.checking(),
            session_notification_status: crate::localized!(
                "WTS refresh notifications: not registered.",
                "Уведомления WTS: не зарегистрированы."
            ),
            startup_history: crate::localized!(
                "Reading recent available Security records...",
                "Чтение последних доступных записей Security…"
            ),
            terminal_history: crate::localized!(
                "Reading Terminal Services, WinRM and WMI record samples...",
                "Чтение выборок записей Terminal Services, WinRM и WMI…"
            ),
            terminal_live: crate::terminal_live::Snapshot::default(),
            tray_available: false,
            health_events: [0; 4],
            audit_stale: false,
            recovery: Recovery::default(),
            examined: 0,
            observed: 0,
            rejected: 0,
            last_rejection: None,
            recent: VecDeque::with_capacity(HISTORY_LIMIT),
        }
    }

    fn reject(&mut self, error: trivzor_core::ParseError) {
        self.examined = self.examined.saturating_add(1);
        self.rejected = self.rejected.saturating_add(1);
        self.last_rejection = Some(error);
    }

    fn observe(&mut self, item: Observation) {
        self.examined = self.examined.saturating_add(1);
        self.observed = self.observed.saturating_add(1);
        let health_index = match item.activity {
            Activity::AuditPolicyChanged => Some(0),
            Activity::AuditLogCleared => Some(1),
            Activity::AuditEventsDropped => Some(2),
            Activity::EventLogShutdown => Some(3),
            _ => None,
        };
        if let Some(index) = health_index {
            self.health_events[index] = self.health_events[index].saturating_add(1);
            self.audit_stale = true;
        }
        if self.recent.len() == HISTORY_LIMIT {
            self.recent.pop_front();
        }
        self.recent.push_back(item);
    }

    fn schedule_recovery(&mut self, now: Instant, error: &io::Error) {
        // A permission failure is not remedied by repeatedly asking Windows.
        // Never elevate or change the audit policy on the user's behalf.
        let delay = if permission_failure(error) {
            self.recovery.deadline = None;
            None
        } else {
            self.recovery.schedule(now)
        };
        self.status = match delay {
            Some(delay) => crate::localized!(
                "Security subscription unavailable: {error}. Retry scheduled after {} s.",
                "Подписка Security недоступна: {error}. Повторная попытка через {} с.",
                delay.as_secs()
            ),
            None => crate::localized!(
                "Security subscription unavailable: {error}. Automatic recovery stopped; reopen Trivzor when conditions permit.",
                "Подписка Security недоступна: {error}. Автовосстановление остановлено; перезапустите Trivzor, когда это будет возможно."
            ),
        };
    }

    fn stop_sensor(&mut self, sensor: &mut Option<Subscription>, error: &io::Error, now: Instant) {
        // Drop the old registration before attempting any new subscription.
        *sensor = None;
        self.recovery.interruptions = self.recovery.interruptions.saturating_add(1);
        self.audit_stale = true;
        self.schedule_recovery(now, error);
    }

    fn poll_recovery(&mut self, sensor: &mut Option<Subscription>, now: Instant) -> bool {
        if sensor.is_some() || !self.recovery.take_due(now) {
            return false;
        }
        match Subscription::open() {
            Ok(value) => {
                *sensor = Some(value);
                self.status = crate::localized!(
                    "Security subscription reopened; future events only. Previous coverage gaps remain.",
                    "Подписка Security восстановлена; только новые события. Прежние пробелы в покрытии сохраняются."
                );
            }
            Err(error) => self.schedule_recovery(Instant::now(), &error),
        }
        true
    }

    fn coverage_text(&self) -> String {
        let base = crate::trf!(
            "{}\r\nCoverage: unknown. Effective audit policy and event loss are not verified.\r\nRemote origin, screen capture and keyboard interception: unverified.\r\nNo observations does not mean no activity.\r\nSubscription interruptions: {} | Automatic reopen attempts: {} / {}\r\nA reopened subscription cannot recover missed events.\r\n\r\n{}\r\n{}\r\nHealth records this run: policy changes={} log cleared={} audit loss={} service shutdown={} (not necessarily malicious)\r\n\r\n{}\r\n{}\r\n{}\r\n\r\n{}\r\nLive rejected: {}",
            "{}\r\nПокрытие: неизвестно. Действующая политика аудита и потери событий не проверены.\r\nУдалённый источник, захват экрана и перехват клавиатуры не подтверждены.\r\nОтсутствие наблюдений не означает отсутствие активности.\r\nПрерывания подписки: {} | Попытки восстановления: {} / {}\r\nПовторная подписка не восстанавливает пропущенные события.\r\n\r\n{}\r\n{}\r\nСобытия состояния мониторинга: изменения политики={} очистка журнала={} потери аудита={} остановка службы={} (не обязательно вредоносные действия)\r\n\r\n{}\r\n{}\r\n{}\r\n\r\n{}\r\nОтклонено новых записей: {}",
            self.status,
            self.recovery.interruptions,
            self.recovery.attempts,
            RETRY_DELAYS.len(),
            self.audit_status,
            if self.audit_stale {
                crate::tr!(
                    "Attention: monitoring-health record or subscription interruption; startup policy snapshot may be stale.",
                    "Внимание: событие состояния мониторинга или прерывание подписки; начальная проверка политики могла устареть."
                )
            } else {
                crate::tr!(
                    "Startup policy snapshot is not continuous verification.",
                    "Проверка политики при запуске не является непрерывным контролем."
                )
            },
            self.health_events[0],
            self.health_events[1],
            self.health_events[2],
            self.health_events[3],
            self.session_status,
            self.session_notification_status,
            self.smb_status,
            self.terminal_live.display(),
            self.rejected
        );
        format!(
            "{base}\r\n\r\n{}\r\n\r\n{}\r\n\r\n{}",
            self.admin_status, self.consent_status, self.inventory_status
        )
    }

    fn activity_text(&self) -> String {
        let mut text = crate::trf!(
            "LIVE ACTIVITY (this run)\r\nExamined: {}   Observations: {}   Recent: {} / {}\r\nFuture events only. No persistent history or active response.\r\n\r\n",
            "ТЕКУЩАЯ АКТИВНОСТЬ (этот запуск)\r\nПроверено: {}   Наблюдений: {}   Последние: {} / {}\r\nТолько новые события. Без сохранения истории и активного реагирования.\r\n\r\n",
            self.examined,
            self.observed,
            self.recent.len(),
            HISTORY_LIMIT
        );
        if let Some(reason) = self.last_rejection {
            text.push_str(&crate::trf!("Live rejected: {} | last reason: {reason:?}. Coverage incomplete.\r\n", "Отклонено новых записей: {} | последняя причина: {reason:?}. Покрытие неполное.\r\n",
                self.rejected
            ));
        }
        for item in self.recent.iter().rev() {
            crate::snapshot::append_ui_observation(&mut text, item);
        }
        text.push_str("\r\n");
        text.push_str(&self.terminal_live.display());
        text
    }

    fn history_text(&self) -> String {
        crate::trf!(
            "STARTUP HISTORY (separate bounded sample)\r\nMay overlap live activity. Not added to live counts or used as recovery.\r\n\r\n{}\r\n\r\n{}",
            "ИСТОРИЯ ПРИ ЗАПУСКЕ (отдельная ограниченная выборка)\r\nМожет пересекаться с текущей активностью. Не входит в текущие счётчики и не восстанавливает пропущенные события.\r\n\r\n{}\r\n\r\n{}",
            self.startup_history,
            self.terminal_history
        )
    }

    fn page_text(&self, page: Page) -> String {
        match page {
            Page::Activity => self.activity_text(),
            Page::History => self.history_text(),
            Page::Coverage => self.coverage_text(),
            Page::Overview => {
                let mut text = crate::trf!(
                    "MONITOR STATUS\r\nPortable, read-only. No installed service.\r\nCoverage: unknown. Screen capture and keyboard interception: not monitored.\r\nNo observations does not mean no activity.\r\n\r\nREMOTE ACCESS (last samples; not continuous coverage)\r\n{}\r\n{}\r\n\r\n",
                    "СОСТОЯНИЕ МОНИТОРИНГА\r\nPortable, только чтение. Служба не установлена.\r\nПокрытие неизвестно. Захват экрана и перехват клавиатуры не отслеживаются.\r\nОтсутствие наблюдений не означает отсутствие активности.\r\n\r\nУДАЛЁННЫЙ ДОСТУП (последние выборки; не непрерывное покрытие)\r\n{}\r\n{}\r\n\r\n",
                    self.session_status.overview(),
                    self.smb_status.overview()
                );
                text.push_str(self.inventory_status.overview());
                text.push_str(crate::tr!(
                    "\r\n\r\nCAMERA / MICROPHONE (current-user Windows records)\r\n",
                    "\r\n\r\nКАМЕРА И МИКРОФОН (записи Windows текущего пользователя)\r\n"
                ));
                text.push_str(self.consent_status.overview());
                text.push_str(&crate::trf!(
                    "\r\n\r\nMONITORING HEALTH (this run)\r\nPolicy changes={} | Log cleared={} | Audit loss={} | Shutdown={}\r\nThese records do not establish malicious intent.\r\n\r\nRECENT LIVE EVENTS (up to 4)\r\n",
                    "\r\n\r\nРАБОТОСПОСОБНОСТЬ МОНИТОРИНГА (этот запуск)\r\nИзменения политики={} | Очистка журнала={} | Потери аудита={} | Остановка службы={}\r\nЭти записи не доказывают вредоносный характер действий.\r\n\r\nПОСЛЕДНИЕ НОВЫЕ СОБЫТИЯ (до 4)\r\n",
                    self.health_events[0], self.health_events[1], self.health_events[2], self.health_events[3]
                ));
                if self.recent.is_empty() {
                    text.push_str(crate::tr!(
                        "No live observations yet; coverage is not established.\r\n",
                        "Новых наблюдений пока нет; покрытие не подтверждено.\r\n"
                    ));
                }
                for item in self.recent.iter().rev().take(4) {
                    crate::snapshot::append_ui_observation(&mut text, item);
                }
                text.push_str(crate::tr!(
                    "\r\nUse Activity, History or Coverage & Health for details.",
                    "\r\nПодробности — в разделах «Активность», «История» и «Покрытие и состояние»."
                ));
                text
            }
        }
    }

    #[cfg(test)]
    fn text(&self) -> String {
        format!(
            "{}\r\n{}\r\n{}",
            self.coverage_text(),
            self.activity_text(),
            self.history_text()
        )
    }
}

fn start_check(read: fn() -> Localized) -> io::Result<Receiver<Localized>> {
    let (sender, receiver) = mpsc::sync_channel(1);
    // Detached one-shot read; no window handles or privileged operations cross
    // threads. Dropping the receiver on close/timeout never waits for the API.
    std::thread::Builder::new().spawn(move || {
        let _ = sender.send(read());
    })?;
    Ok(receiver)
}

fn audit_display() -> Localized {
    let sample = crate::health::snapshot();
    Localized::render(|| sample.display())
}

fn poll_check(
    receiver: &Receiver<Localized>,
    deadline: Instant,
    label: (&str, &str),
) -> Option<Localized> {
    match receiver.try_recv() {
        Ok(status) => Some(status),
        Err(TryRecvError::Disconnected) => Some(crate::localized!(
            "{}: unavailable (worker ended).",
            "{}: недоступно (проверка завершилась).",
            if crate::localization::current() == crate::localization::Language::English {
                label.0
            } else {
                label.1
            }
        )),
        Err(TryRecvError::Empty) if Instant::now() >= deadline => Some(crate::localized!(
            "{}: unavailable (startup query timed out).",
            "{}: недоступно (превышено время ожидания).",
            if crate::localization::current() == crate::localization::Language::English {
                label.0
            } else {
                label.1
            }
        )),
        Err(TryRecvError::Empty) => None,
    }
}

// At most one outstanding native query. Notifications and audit records
// coalesce into a pending bit; a hung worker disables further refreshes for
// this window lifetime rather than accumulating detached threads.
#[derive(Clone, Copy)]
enum SessionKind {
    Rdp,
    Smb,
    Consent,
    Inventory,
}

impl SessionKind {
    fn label(self) -> &'static str {
        match self {
            Self::Rdp => crate::tr!("RDP sessions", "RDP-сеансы"),
            Self::Smb => crate::tr!("SMB server sessions", "Сеансы SMB-сервера"),
            Self::Consent => {
                crate::tr!("Camera and microphone records", "Записи камеры и микрофона")
            }
            Self::Inventory => crate::tr!(
                "Remote access inventory",
                "Инвентаризация удалённого доступа"
            ),
        }
    }

    fn read(self) -> fn() -> Localized {
        match self {
            Self::Rdp => crate::sessions::sample_display,
            Self::Smb => crate::smb_sessions::sample_display,
            Self::Consent => crate::consent::sample_display,
            Self::Inventory => crate::inventory::sample_display,
        }
    }

    fn checking(self) -> Localized {
        crate::localized!(
            "{}: checking local sample...",
            "{}: проверка локальных данных…",
            self.label()
        )
    }

    fn pending(self) -> Localized {
        crate::localized!(
            "{}: change hint received; refreshed sample pending.",
            "{}: получено уведомление об изменении; ожидается обновление данных.",
            self.label()
        )
    }
}

struct SessionRefresh {
    kind: SessionKind,
    receiver: Option<Receiver<Localized>>,
    pending: bool,
    disabled: bool,
    next_allowed: Instant,
    deadline: Instant,
}

impl SessionRefresh {
    fn new(now: Instant, kind: SessionKind) -> Self {
        Self {
            kind,
            receiver: None,
            pending: true,
            disabled: false,
            next_allowed: now,
            deadline: now,
        }
    }

    fn hint(&mut self) -> bool {
        if self.disabled || self.pending {
            return false;
        }
        self.pending = true;
        true
    }

    fn poll(&mut self, now: Instant, status: &mut Localized) -> bool {
        let mut changed = false;
        if let Some(receiver) = &self.receiver {
            match receiver.try_recv() {
                Ok(value) => {
                    self.receiver = None;
                    *status = if self.pending {
                        self.kind.pending()
                    } else {
                        value
                    };
                    changed = true;
                }
                Err(TryRecvError::Disconnected) => {
                    self.receiver = None;
                    *status = crate::localized!(
                        "{}: unavailable (worker ended).",
                        "{}: недоступно (фоновая проверка завершилась).",
                        self.kind.label()
                    );
                    changed = true;
                }
                Err(TryRecvError::Empty) if now >= self.deadline => {
                    self.receiver = None;
                    self.pending = false;
                    self.disabled = true;
                    *status = crate::localized!(
                        "{}: query timed out; refresh stopped until relaunch. Coverage unknown.",
                        "{}: превышено время ожидания; обновление остановлено до перезапуска. Покрытие неизвестно.",
                        self.kind.label()
                    );
                    return true;
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if self.pending && !self.disabled && self.receiver.is_none() && now >= self.next_allowed {
            self.pending = false;
            self.next_allowed = now + SESSION_REFRESH_INTERVAL;
            self.deadline = now + SESSION_QUERY_TIMEOUT;
            match start_check(self.kind.read()) {
                Ok(receiver) => {
                    self.receiver = Some(receiver);
                    *status = self.kind.checking();
                }
                Err(_) => {
                    self.disabled = true;
                    *status = crate::localized!(
                        "{}: unavailable (worker start failed).",
                        "{}: недоступно (не удалось запустить проверку).",
                        self.kind.label()
                    );
                }
            }
            changed = true;
        }
        changed
    }

    fn needs_wake(&self) -> bool {
        self.receiver.is_some() || self.pending
    }
}

fn session_audit_hint(activity: &Activity) -> bool {
    matches!(
        activity,
        Activity::RemoteInteractiveLogonSucceeded
            | Activity::SessionReconnected
            | Activity::SessionDisconnected
    )
}

fn smb_audit_hint(activity: &Activity) -> bool {
    matches!(
        activity,
        Activity::ShareAuditEvent | Activity::ShareAccessCheck
    )
}

pub(crate) fn run() -> io::Result<()> {
    // The scope outlives the window and restores the original thread context.
    let _dpi_scope = crate::dpi::Scope::enter();
    let mut window = Window::new()?;
    let (mut subscription, status) = match Subscription::open() {
        Ok(value) => (
            Some(value),
            crate::localized!("Security subscription open.", "Подписка Security открыта."),
        ),
        Err(error) => (
            None,
            crate::localized!(
                "Security subscription unavailable: {error}",
                "Подписка Security недоступна: {error}"
            ),
        ),
    };
    let mut view = ActivityView::new(status);
    let mut history = match start_check(crate::snapshot::startup_history_display) {
        Ok(receiver) => Some(receiver),
        Err(_) => {
            view.startup_history = crate::localized!(
                "Startup history unavailable (worker start failed).",
                "История при запуске недоступна: не удалось запустить проверку."
            );
            None
        }
    };
    let mut terminal_history = match start_check(crate::terminal_history::startup_display) {
        Ok(receiver) => Some(receiver),
        Err(_) => {
            view.terminal_history = crate::localized!(
                "Operational record samples unavailable (worker start failed).",
                "Выборки операционных записей недоступны: не удалось запустить проверку."
            );
            None
        }
    };
    let mut audit = match start_check(audit_display) {
        Ok(receiver) => Some(receiver),
        Err(_) => {
            view.audit_status = crate::localized!(
                "Audit policy and event source: unavailable (worker start failed).",
                "Политика аудита и источник событий недоступны: не удалось запустить проверку."
            );
            None
        }
    };
    let mut admin_health = match start_check(crate::source_health::admin_display) {
        Ok(receiver) => Some(receiver),
        Err(_) => {
            view.admin_status = crate::localized!(
                "Remote administration prerequisites unavailable (worker start failed).",
                "Предпосылки удалённого администрирования недоступны: не удалось запустить проверку."
            );
            None
        }
    };
    view.session_notification_status = match window.register_session_notifications() {
        Ok(()) => crate::localized!(
            "WTS refresh notifications registered; delivery and visibility unverified.",
            "Уведомления WTS зарегистрированы; доставка и видимость не подтверждены."
        ),
        Err(error) => crate::localized!(
            "WTS refresh notifications unavailable ({error}); refresh on relevant audit records only.",
            "Уведомления WTS недоступны ({error}); обновление только по соответствующим событиям аудита."
        ),
    };
    let mut terminal = match crate::terminal_live::Live::open() {
        Ok(live) => Some(live),
        Err(_) => {
            view.terminal_live = crate::terminal_live::Snapshot::unavailable();
            None
        }
    };
    let mut sessions = SessionRefresh::new(Instant::now(), SessionKind::Rdp);
    let mut smb = SessionRefresh::new(Instant::now(), SessionKind::Smb);
    let mut consent = SessionRefresh::new(Instant::now(), SessionKind::Consent);
    let mut consent_due = Instant::now();
    let mut inventory = SessionRefresh::new(Instant::now(), SessionKind::Inventory);
    let mut inventory_due = Instant::now();
    sessions.poll(Instant::now(), &mut view.session_status);
    smb.poll(Instant::now(), &mut view.smb_status);
    let audit_deadline = Instant::now() + Duration::from_secs(10);
    let mut available = subscription.is_some();
    view.tray_available = window.init_tray(available);
    let mut page = Page::Overview;
    window.render(&view, page)?;
    window.show();
    loop {
        let mut messages = 0;
        let mut msg = MSG::default();
        for _ in 0..BATCH_LIMIT {
            // SAFETY: initialized MSG, current thread message queue, no filter.
            if unsafe { PeekMessageW(&mut msg, ptr::null_mut(), 0, 0, PM_REMOVE) } == 0 {
                break;
            }
            if msg.message == WM_QUIT {
                return Ok(());
            }
            messages += 1;
            // SAFETY: message retrieved by PeekMessageW on this thread.
            unsafe {
                if IsDialogMessageW(window.top, &msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        }

        let mut processed = 0;
        let mut dirty = APPEARANCE_DIRTY.replace(false);
        if DPI_DIRTY.replace(false) {
            window.apply_dpi();
        }
        let language_changed = LANGUAGE_DIRTY.replace(false);
        if language_changed {
            window.refresh_language()?;
        }
        if let Some(status) = audit.as_ref().and_then(|receiver| {
            poll_check(
                receiver,
                audit_deadline,
                (
                    "Audit policy and event source",
                    "Политика аудита и источник событий",
                ),
            )
        }) {
            view.audit_status = status;
            audit = None;
            dirty = true;
        }
        if let Some(status) = admin_health.as_ref().and_then(|receiver| {
            poll_check(
                receiver,
                audit_deadline,
                (
                    "Remote administration prerequisites",
                    "Предпосылки удалённого администрирования",
                ),
            )
        }) {
            view.admin_status = status;
            admin_health = None;
            dirty = true;
        }
        if let Some(status) = history.as_ref().and_then(|receiver| {
            poll_check(
                receiver,
                audit_deadline,
                ("Startup history", "История при запуске"),
            )
        }) {
            view.startup_history = status;
            history = None;
            dirty = true;
        }
        if let Some(status) = terminal_history.as_ref().and_then(|receiver| {
            poll_check(
                receiver,
                audit_deadline,
                ("Operational record samples", "Выборки операционных записей"),
            )
        }) {
            view.terminal_history = status;
            terminal_history = None;
            dirty = true;
        }
        if let Some(live) = &terminal {
            match live.sample() {
                Ok(snapshot) if snapshot != view.terminal_live => {
                    view.terminal_live = snapshot;
                    dirty = true;
                }
                Ok(_) => {}
                Err(_) => {
                    view.terminal_live = view.terminal_live.interrupted();
                    terminal = None;
                    dirty = true;
                }
            }
        }
        let mut session_hint = SESSION_HINT.replace(false);
        let mut smb_hint = false;
        let mut failure = None;
        if let Some(sensor) = &subscription {
            for _ in 0..BATCH_LIMIT {
                match sensor.poll() {
                    Ok(Read::Empty) => break,
                    Ok(Read::Ignored) => {
                        view.examined = view.examined.saturating_add(1);
                    }
                    Ok(Read::Rejected(error)) => view.reject(error),
                    Ok(Read::Observed(item)) => {
                        session_hint |= session_audit_hint(&item.activity);
                        smb_hint |= smb_audit_hint(&item.activity);
                        view.observe(item);
                    }
                    Err(error) => {
                        failure = Some(error);
                        break;
                    }
                }
                processed += 1;
                dirty = true;
            }
        }
        if let Some(error) = failure {
            view.stop_sensor(&mut subscription, &error, Instant::now());
            dirty = true;
        }
        if view.poll_recovery(&mut subscription, Instant::now()) {
            dirty = true;
        }
        if session_hint && sessions.hint() {
            view.session_status = SessionKind::Rdp.pending();
            dirty = true;
        }
        if smb_hint && smb.hint() {
            view.smb_status = SessionKind::Smb.pending();
            dirty = true;
        }
        dirty |= sessions.poll(Instant::now(), &mut view.session_status);
        dirty |= smb.poll(Instant::now(), &mut view.smb_status);
        let now = Instant::now();
        if now >= consent_due {
            consent.hint();
            consent_due = now + Duration::from_secs(10);
        }
        dirty |= consent.poll(now, &mut view.consent_status);
        if now >= inventory_due {
            inventory.hint();
            inventory_due = now + Duration::from_secs(30);
        }
        dirty |= inventory.poll(now, &mut view.inventory_status);
        if TRAY_OPEN.replace(false) && view.tray_available {
            window.restore();
        }
        let restart = TRAY_RESTART.replace(false);
        let current = subscription.is_some();
        if restart || current != available || language_changed {
            available = current;
            view.tray_available = window.update_tray(available, restart);
            dirty = true;
        }
        let selected = PAGE.get();
        if dirty || selected != page {
            page = selected;
            window.render(&view, page)?;
        }
        if processed == BATCH_LIMIT || messages == BATCH_LIMIT {
            // Drain in bounded batches so input and close remain responsive under bursts.
            continue;
        }
        let mut signals: [HANDLE; 2] = [ptr::null_mut(); 2];
        let mut count = 0u32;
        for signal in [
            subscription.as_ref().map(Subscription::signal_handle),
            terminal
                .as_ref()
                .map(crate::terminal_live::Live::signal_handle),
        ]
        .into_iter()
        .flatten()
        {
            signals[count as usize] = signal;
            count += 1;
        }
        let handles = if count == 0 {
            ptr::null()
        } else {
            signals.as_ptr()
        };
        // SAFETY: zero to two live borrowed signals, current thread message queue.
        // Low-frequency health check catches signaling failures; either
        // subscription signal or messages normally wake the UI immediately.
        let base_timeout = if count == 0
            && audit.is_none()
            && admin_health.is_none()
            && history.is_none()
            && terminal_history.is_none()
            && !sessions.needs_wake()
            && !smb.needs_wake()
        {
            INFINITE
        } else {
            2000
        };
        let base_timeout = if consent.disabled && inventory.disabled {
            base_timeout
        } else {
            base_timeout.min(2000)
        };
        let timeout = view.recovery.wait_timeout(Instant::now(), base_timeout);
        let result = unsafe {
            MsgWaitForMultipleObjectsEx(count, handles, timeout, QS_ALLINPUT, MWMO_INPUTAVAILABLE)
        };
        if result == WAIT_FAILED {
            return Err(io::Error::last_os_error());
        }
        if !(WAIT_OBJECT_0..=WAIT_OBJECT_0 + count).contains(&result) && result != WAIT_TIMEOUT {
            return Err(io::Error::other("unexpected UI wait result"));
        }
    }
}

#[cfg(test)]
pub(crate) fn assert_session_snapshot() {
    let mut window = Window::new().expect("native session snapshot window");
    match window.register_session_notifications() {
        Ok(()) => println!("Native WTS notification registration succeeded; delivery unverified."),
        Err(error) => println!("WTS notification registration INCONCLUSIVE: {error}"),
    }
    // SAFETY: same-thread live fixture window; synthetic hints only.
    // No session ID is consumed; repeated messages coalesce.
    SESSION_HINT.set(false);
    unsafe {
        SendMessageW(window.top, WM_WTSSESSION_CHANGE, 3, 0);
        SendMessageW(window.top, WM_WTSSESSION_CHANGE, 4, 0);
    }
    assert!(SESSION_HINT.replace(false));
    assert!(!SESSION_HINT.replace(false));
    // Remote-control changes are refresh hints, never trusted observations.
    unsafe { SendMessageW(window.top, WM_WTSSESSION_CHANGE, 9, 0) };
    assert!(SESSION_HINT.replace(false));
    let mut view = ActivityView::new("WTS fixture: coverage unknown".into());
    let receiver = start_check(crate::sessions::sample_display).expect("native WTS worker");
    view.session_status = receiver
        .recv_timeout(Duration::from_secs(10))
        .expect("WTS startup snapshot");
    assert!(
        view.session_status
            .contains("RDP sessions (sampled state):")
    );
    assert!(
        view.session_status
            .contains("Visible sessions only; last sample")
    );
    assert!(view.session_status.contains("Current session:"));
    let text = view.text();
    assert!(text.contains("Coverage: unknown"));
    window
        .set_text(&text)
        .expect("native session snapshot display");
    // SAFETY: live same-thread child, read text length only.
    assert_eq!(
        unsafe { GetWindowTextLengthW(window.content) } as usize,
        text.encode_utf16().count()
    );
}

#[cfg(test)]
pub(crate) fn assert_live_observation(item: Observation) {
    let window = Window::new().expect("native window for live fixture");
    let id = item.record_id;
    let mut view = ActivityView::new("Live fixture: coverage unknown".into());
    let receiver = start_check(audit_display).expect("native audit worker");
    view.audit_status = receiver
        .recv_timeout(Duration::from_secs(10))
        .expect("audit startup snapshot");
    assert!(view.audit_status.contains("Logon:"));
    assert!(view.audit_status.contains("Other Logon/Logoff Events:"));
    assert!(view.audit_status.contains("File Share:"));
    assert!(view.audit_status.contains("Detailed File Share:"));
    assert!(view.audit_status.contains("Event Log service (sample):"));
    assert!(view.audit_status.contains("Security channel (sample):"));
    assert!(view.audit_status.contains("DXGI lifecycle manifest:"));
    assert!(view.audit_status.contains("DXGI frame manifest:"));
    assert!(
        view.audit_status
            .contains("ETW default controller identity:")
    );
    assert!(
        view.audit_status
            .contains("Privacy event monitoring: inactive.")
    );
    assert!(
        view.page_text(Page::Coverage)
            .contains("DXGI frame manifest:")
    );
    assert!(
        view.page_text(Page::Coverage)
            .contains("Windows Graphics Capture and GDI unsupported.")
    );
    view.admin_status = start_check(crate::source_health::admin_display)
        .expect("native administration prerequisite worker")
        .recv_timeout(Duration::from_secs(10))
        .expect("bounded native administration prerequisite sample");
    assert!(
        view.admin_status
            .contains("RemoteRegistry service (sample):")
    );
    assert!(
        view.admin_status
            .contains("Microsoft-Windows-WMI-Activity/Operational channel (sample):")
    );
    assert!(
        view.page_text(Page::Coverage)
            .contains("Remote administration prerequisites")
    );
    view.observe(item);
    let history = start_check(crate::snapshot::startup_history_display)
        .expect("native startup history worker")
        .recv_timeout(Duration::from_secs(10))
        .expect("bounded native startup history");
    assert!(
        !history.contains("unavailable"),
        "startup history query failed"
    );
    if history.contains(&format!("#{id}  Event 4625")) {
        println!("Startup history contains controlled native 4625; live counts remain separate.");
    } else {
        println!("Startup history controlled record INCONCLUSIVE: outside displayed sample.");
    }
    view.startup_history = history;
    assert_eq!(view.observed, 1);
    let text = view.text();
    assert!(text.contains("STARTUP HISTORY (separate bounded sample)"));
    assert!(text.contains(&format!("#{id}  Event 4625")));
    window.set_text(&text).expect("native live observation");
    // SAFETY: live same-thread child, read text length only.
    assert_eq!(
        unsafe { GetWindowTextLengthW(window.content) } as usize,
        text.encode_utf16().count()
    );
}

// Called only by the existing isolated controlled native fixture, after its
// earlier subscription has been closed. The error is injected, not induced
// by modifying Windows audit or stopping Event Log.
#[cfg(test)]
pub(crate) fn assert_native_recovery(
    sensor: Subscription,
    after_reopen: impl FnOnce(&Subscription) -> Observation,
) {
    let mut sensor = Some(sensor);
    let error = match sensor.as_ref().unwrap().poll() {
        Err(error) => error,
        Ok(_) => panic!("injected subscription failure not visible"),
    };
    let mut view = ActivityView::new("Live recovery fixture".into());
    let now = Instant::now();
    view.stop_sensor(&mut sensor, &error, now);
    assert!(sensor.is_none());
    assert_eq!(view.recovery.interruptions, 1);
    assert!(!view.poll_recovery(&mut sensor, now));
    assert!(view.poll_recovery(&mut sensor, now + RETRY_DELAYS[0]));
    let reopened = sensor.as_ref().expect("native subscription reopened");
    assert!(reopened.poll().is_ok());
    let item = after_reopen(reopened);
    assert_eq!(item.activity, Activity::NetworkLogonFailed);
    assert_eq!(item.event_id, 4625);
    let id = item.record_id;
    view.observe(item);
    assert!(view.recovery.deadline.is_none());
    assert_eq!(view.recovery.attempts, 1);
    assert!(view.audit_stale);
    let window = Window::new().expect("native recovery window");
    let text = view.text();
    assert!(text.contains("Previous coverage gaps remain."));
    assert!(text.contains(&format!("#{id}  Event 4625")));
    assert!(text.contains("Subscription interruptions: 1"));
    assert!(text.contains("Coverage: unknown"));
    window.set_text(&text).expect("native recovery status");
    // SAFETY: live same-thread child, read text length only.
    assert_eq!(
        unsafe { GetWindowTextLengthW(window.content) } as usize,
        text.encode_utf16().count()
    );
    println!(
        "native subscription reopened after injected fault; new local 4625 delivered; previous gap remains visible"
    );
}

#[cfg(test)]
#[path = "ui_visual_fixture.rs"]
mod visual_fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use trivzor_core::{AuditOutcome, EndpointHint, SourceHint};

    #[test]
    fn overview_uses_cached_compact_samples_and_keeps_details() {
        let mut view = ActivityView::new("Security fixture".into());
        view.consent_status = crate::localized!("Detailed camera sentinel", "Подробная камера")
            .with_overview(|| crate::tr!("Camera summary", "Кратко: камера").into());
        view.inventory_status =
            crate::localized!("Detailed inventory sentinel", "Подробная инвентаризация")
                .with_overview(|| crate::tr!("Inventory summary", "Кратко: инвентаризация").into());
        view.session_status = crate::localized!("Detailed RDP sentinel", "Подробные RDP")
            .with_overview(|| crate::tr!("RDP summary", "Кратко: RDP").into());
        view.smb_status = crate::localized!("Detailed SMB sentinel", "Подробные SMB")
            .with_overview(|| crate::tr!("SMB summary", "Кратко: SMB").into());
        let overview = view.page_text(Page::Overview);
        assert!(overview.contains("RDP summary"));
        assert!(overview.contains("SMB summary"));
        assert!(!overview.contains("Detailed RDP sentinel"));
        assert!(!overview.contains("Detailed SMB sentinel"));
        assert!(
            overview.find("Inventory summary").unwrap() < overview.find("Camera summary").unwrap()
        );
        assert!(overview.contains("Camera summary"));
        assert!(overview.contains("Inventory summary"));
        assert!(overview.contains("Screen capture and keyboard interception: not monitored."));
        assert!(!overview.contains("Detailed camera sentinel"));
        assert!(!overview.contains("Detailed inventory sentinel"));
        let coverage = view.page_text(Page::Coverage);
        assert!(coverage.contains("Detailed camera sentinel"));
        assert!(coverage.contains("Detailed inventory sentinel"));
        assert!(coverage.contains("Detailed RDP sentinel"));
        assert!(coverage.contains("Detailed SMB sentinel"));
        crate::localization::initialize(Some(crate::localization::Language::Russian));
        assert!(view.page_text(Page::Overview).contains("Кратко: камера"));
        assert!(view.page_text(Page::Overview).contains("Кратко: RDP"));
        assert!(view.page_text(Page::Overview).contains("Кратко: SMB"));
        assert!(view.page_text(Page::Coverage).contains("Подробная камера"));
        crate::localization::initialize(Some(crate::localization::Language::English));
        view.consent_status = SessionKind::Consent.pending();
        assert!(view.page_text(Page::Overview).contains("pending"));
        assert!(!view.page_text(Page::Overview).contains("Camera summary"));
    }

    #[test]
    fn session_refresh_coalesces_hints_and_stops_after_timeout() {
        let now = Instant::now();
        let mut refresh = SessionRefresh::new(now, SessionKind::Rdp);
        assert!(!refresh.hint());
        let (sender, receiver) = mpsc::sync_channel(1);
        refresh.receiver = Some(receiver);
        refresh.pending = false;
        refresh.deadline = now + SESSION_QUERY_TIMEOUT;
        refresh.next_allowed = now + SESSION_REFRESH_INTERVAL;
        let mut status = Localized::default();
        assert!(refresh.hint());
        assert!(!refresh.hint());
        assert!(!refresh.poll(now, &mut status));
        assert!(refresh.needs_wake());
        assert!(refresh.poll(now + SESSION_QUERY_TIMEOUT, &mut status));
        assert!(status.contains("timed out"));
        assert!(!refresh.hint());
        assert!(!refresh.needs_wake());
        assert!(sender.send("late sample".into()).is_err());
        assert!(!refresh.poll(now + Duration::from_secs(60), &mut status));
        assert!(session_audit_hint(&Activity::SessionReconnected));
        assert!(session_audit_hint(&Activity::SessionDisconnected));
        assert!(session_audit_hint(
            &Activity::RemoteInteractiveLogonSucceeded
        ));
        assert!(!session_audit_hint(&Activity::NetworkLogonFailed));
        assert!(smb_audit_hint(&Activity::ShareAuditEvent));
        assert!(smb_audit_hint(&Activity::ShareAccessCheck));
        assert!(!smb_audit_hint(&Activity::SessionReconnected));
    }

    #[test]
    fn session_refresh_does_not_publish_pre_hint_sample() {
        let now = Instant::now();
        let mut refresh = SessionRefresh::new(now, SessionKind::Rdp);
        let (sender, receiver) = mpsc::sync_channel(1);
        refresh.receiver = Some(receiver);
        refresh.pending = false;
        refresh.next_allowed = now + SESSION_REFRESH_INTERVAL;
        assert!(refresh.hint());
        sender.send("obsolete sample".into()).unwrap();
        let mut status = Localized::default();
        assert!(refresh.poll(now, &mut status));
        assert!(status.contains("pending"));
        assert!(refresh.receiver.is_none());
        assert!(refresh.needs_wake());
        assert!(!refresh.poll(now, &mut status));
    }

    #[test]
    fn smb_refresh_is_independent_and_stale_sample_is_not_published() {
        let now = Instant::now();
        let mut rdp = SessionRefresh::new(now, SessionKind::Rdp);
        let mut smb = SessionRefresh::new(now, SessionKind::Smb);
        rdp.pending = false;
        let (sender, receiver) = mpsc::sync_channel(1);
        smb.receiver = Some(receiver);
        smb.pending = false;
        smb.next_allowed = now + SESSION_REFRESH_INTERVAL;
        assert!(smb.hint());
        sender.send("obsolete SMB sample".into()).unwrap();
        let mut view = ActivityView::new("Security fixture".into());
        assert!(smb.poll(now, &mut view.smb_status));
        assert!(view.smb_status.contains("SMB server sessions"));
        assert!(view.smb_status.contains("pending"));
        assert!(!rdp.needs_wake());
        assert!(
            view.page_text(Page::Overview)
                .contains("SMB server sessions")
        );
        assert!(
            view.page_text(Page::Coverage)
                .contains("SMB server sessions")
        );
        assert_eq!(view.observed, 0);
    }

    #[test]
    fn native_fonts_match_current_window_dpi() {
        use windows_sys::Win32::Graphics::Gdi::{GetObjectW, LOGFONTW};
        let _scope = crate::dpi::Scope::enter();
        let mut window = Window::new().expect("native DPI fixture");
        let dpi = crate::dpi::current(window.top);
        assert_eq!(window.dpi, dpi);
        for (font, reference) in [(window.heading_font, 22), (window.body_font, 14)] {
            assert!(!font.is_null());
            let mut description = LOGFONTW::default();
            // SAFETY: owned live font, exact initialized output buffer.
            let read = unsafe {
                GetObjectW(
                    font,
                    std::mem::size_of::<LOGFONTW>() as i32,
                    (&mut description as *mut LOGFONTW).cast(),
                )
            };
            assert_eq!(read as usize, std::mem::size_of::<LOGFONTW>());
            assert_eq!(description.lfHeight, -crate::dpi::px(reference, dpi));
        }
        let body = window.body_font;
        window.apply_dpi();
        assert_eq!(
            window.body_font, body,
            "unchanged DPI must not allocate a font"
        );
    }

    #[test]
    fn native_language_change_preserves_cached_evidence_and_live_counters() {
        let window = Window::new().expect("native language fixture");
        let mut view = ActivityView::new(crate::localized!(
            "Security subscription open.",
            "Подписка Security открыта."
        ));
        view.startup_history = crate::localized!("History sentinel 128", "История 128");
        view.audit_status = crate::localized!("Audit sentinel", "Политика аудита");
        view.admin_status = crate::localized!("Admin sentinel", "Предпосылки администрирования");
        view.session_status = crate::localized!("Session sentinel", "Сеансы");
        view.examined = 5;
        view.observed = 3;
        view.rejected = 2;
        view.recovery.interruptions = 1;
        for (language, heading, history) in [
            (
                crate::localization::Language::English,
                "Coverage",
                "History sentinel 128",
            ),
            (
                crate::localization::Language::Russian,
                "Покрытие",
                "История 128",
            ),
        ] {
            // SAFETY: same-thread owned button; test fixture does not save preferences.
            unsafe {
                let button = GetDlgItem(window.top, LANGUAGE_ID);
                SendMessageW(
                    window.top,
                    WM_COMMAND,
                    LANGUAGE_ID as usize,
                    button as LPARAM,
                );
            }
            assert_eq!(crate::localization::current(), language);
            window.refresh_language().unwrap();
            window.render(&view, Page::Coverage).unwrap();
            let coverage = view.page_text(Page::Coverage);
            assert!(coverage.contains(heading));
            assert!(coverage.contains(crate::tr!(
                "Admin sentinel",
                "Предпосылки администрирования"
            )));
            assert!(view.page_text(Page::History).contains(history));
            assert_eq!(
                (
                    view.examined,
                    view.observed,
                    view.rejected,
                    view.recovery.interruptions
                ),
                (5, 3, 2, 1)
            );
        }
        crate::localization::initialize(None);
        LANGUAGE_DIRTY.set(false);
        APPEARANCE_DIRTY.set(false);
    }

    #[test]
    fn native_theme_selection_owns_brushes_and_preserves_system_fallback() {
        let first = Window::new().expect("native theme fixture");
        let second = Window::new().expect("independent window");
        for expected in [Theme::Light, Theme::Dark, Theme::System] {
            // SAFETY: owned native theme button; exercises actual command route.
            unsafe {
                let button = GetDlgItem(first.top, THEME_ID);
                SendMessageW(first.top, WM_COMMAND, THEME_ID as usize, button as LPARAM);
            }
            THEMES.with(|themes| {
                let themes = themes.borrow();
                let state = &themes[&(first.top as usize)];
                assert_eq!(state.choice, expected);
                if expected == Theme::System || contrast_required() {
                    assert!(state.palette.is_none());
                } else {
                    assert!(state.palette.is_some());
                }
                assert_eq!(themes[&(second.top as usize)].choice, Theme::System);
            });
            let expected_style = if expected == Theme::System || contrast_required() {
                BS_PUSHBUTTON
            } else {
                BS_OWNERDRAW
            };
            for id in theme_button_ids() {
                // SAFETY: query styles of each own native fixture button.
                unsafe {
                    let child = GetDlgItem(first.top, id);
                    assert_eq!(
                        GetWindowLongW(child, GWL_STYLE) & BS_TYPEMASK,
                        expected_style
                    );
                    let other = GetDlgItem(second.top, id);
                    assert_eq!(
                        GetWindowLongW(other, GWL_STYLE) & BS_TYPEMASK,
                        BS_PUSHBUTTON
                    );
                }
            }
        }
        let key = first.top as usize;
        drop(first);
        THEMES.with(|themes| {
            assert!(!themes.borrow().contains_key(&key));
            assert!(themes.borrow().contains_key(&(second.top as usize)));
        });
        assert!(colors(Theme::System).is_none());
        assert_eq!(colors(Theme::Dark).unwrap().canvas, rgb(0x11, 0x1c, 0x26));
        assert_eq!(colors(Theme::Light).unwrap().canvas, rgb(0xf3, 0xf6, 0xf8));
    }

    #[test]
    fn elevation_and_literal_captions_are_independent_of_coverage() {
        let size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
        assert_eq!(Elevation::from_query(true, size, 0), Elevation::Standard);
        assert_eq!(Elevation::from_query(true, size, 1), Elevation::Elevated);
        assert_eq!(Elevation::from_query(false, size, 1), Elevation::Unknown);
        assert_eq!(Elevation::from_query(true, 0, 1), Elevation::Unknown);
        assert_eq!(caption_text("Coverage & Health"), "Coverage && Health");
        let window = Window::new().expect("native elevation fixture");
        assert_ne!(
            window.elevation,
            Elevation::Unknown,
            "hosted process token query"
        );
        let view = ActivityView::new("Test: coverage unknown".into());
        for page in [Page::Overview, Page::Coverage] {
            window.render(&view, page).expect("native page");
            let expected = footer_text(window.elevation, false);
            let mut buffer = [0u16; 256];
            // SAFETY: live native child; bounded initialized UTF-16 output.
            let length = unsafe {
                GetWindowTextW(
                    GetDlgItem(window.top, FOOTER_ID),
                    buffer.as_mut_ptr(),
                    buffer.len() as i32,
                )
            };
            assert_eq!(
                String::from_utf16(&buffer[..length as usize]).unwrap(),
                expected
            );
        }
        for state in [Elevation::Standard, Elevation::Elevated, Elevation::Unknown] {
            let footer = footer_text(state, false);
            assert!(footer.contains(state.label()));
            assert!(footer.contains("No service"));
        }
    }

    #[test]
    fn tray_hints_and_tooltip_remain_non_authoritative() {
        assert!(tray_activation(((TRAY_ID << 16) | NIN_KEYSELECT) as LPARAM));
        assert!(!tray_activation(NIN_SELECT as LPARAM));
        assert!(!tray_activation(((TRAY_ID << 16) | WM_CLOSE) as LPARAM));
        let window = Window::new().expect("native tray fixture window");
        let mut tray = Tray::new(window.top, window.instance).expect("native tray icon");
        for available in [true, false] {
            tray.set_tooltip(available);
            let end = tray.data.szTip.iter().position(|unit| *unit == 0).unwrap();
            let text = String::from_utf16(&tray.data.szTip[..end]).unwrap();
            assert!(text.contains("Coverage"));
            assert!(text.contains("Portable"));
            assert!(!text.contains("Safe"));
        }
        if tray.register(true) {
            assert!(tray.registered);
            if tray.update(false) {
                println!("Native shell accepted portable tray add, version and modification.");
            } else {
                println!("Native tray update unavailable; coverage remains incomplete.");
            }
        } else {
            println!("Native tray shell registration INCONCLUSIVE on this runner.");
        }
        // Tray Drop removes its own registration before the fixture window.
    }

    #[test]
    fn native_fixture_class_registrations_do_not_conflict() {
        let first = Window::new().expect("first fixture class");
        let second = Window::new().expect("second fixture class");
        assert_ne!(first.class, second.class);
        drop(first);
        second
            .set_text("second fixture still owns its window")
            .unwrap();
    }

    #[test]
    fn native_metrics_display_typed_counts_in_both_languages() {
        let window = Window::new().expect("native metric cards");
        let mut view = ActivityView::new("Security fixture".into());
        view.observed = 23;
        view.rejected = 7;
        view.recovery.interruptions = 2;
        for language in [
            crate::localization::Language::English,
            crate::localization::Language::Russian,
        ] {
            crate::localization::initialize(Some(language));
            window.render(&view, Page::Overview).expect("metric render");
            for (index, label) in metric_labels().into_iter().enumerate() {
                for (id, expected) in [
                    (METRIC_LABELS[index], label),
                    (METRIC_VALUES[index], ["23", "7", "2"][index]),
                ] {
                    let mut text = [0u16; 64];
                    // SAFETY: own native child and bounded writable text buffer.
                    let count = unsafe {
                        GetWindowTextW(
                            GetDlgItem(window.top, id),
                            text.as_mut_ptr(),
                            text.len() as i32,
                        )
                    };
                    assert!(count > 0);
                    assert_eq!(
                        String::from_utf16(&text[..count as usize]).unwrap(),
                        expected
                    );
                }
            }
        }
        crate::localization::initialize(None);
    }

    #[test]
    fn native_navigation_preserves_separate_evidence_views() {
        let window = Window::new().expect("native navigation window");
        let mut view = ActivityView::new("Test: subscription open".into());
        view.startup_history = "Historical sample sentinel".into();
        view.reject(trivzor_core::ParseError::InvalidSource);
        assert!(view.page_text(Page::Overview).contains("Coverage: unknown"));
        assert!(
            !view
                .page_text(Page::Activity)
                .contains("Historical sample sentinel")
        );
        assert!(
            view.page_text(Page::History)
                .contains("Historical sample sentinel")
        );
        assert!(view.page_text(Page::Coverage).contains("Live rejected: 1"));
        for (index, page) in [
            Page::Overview,
            Page::Activity,
            Page::History,
            Page::Coverage,
        ]
        .into_iter()
        .enumerate()
        {
            let id = NAV_START + index as i32;
            // SAFETY: live fixture children; synthetic click on own button only.
            unsafe {
                let button = GetDlgItem(window.top, id);
                assert!(!button.is_null());
                SendMessageW(window.top, WM_COMMAND, id as usize, button as LPARAM);
            }
            assert!(PAGE.get() == page);
            window.render(&view, page).expect("native page render");
            // SAFETY: live same-thread body control.
            assert_eq!(
                unsafe { GetWindowTextLengthW(window.content) } as usize,
                view.page_text(page).encode_utf16().count()
            );
        }
    }

    #[test]
    fn live_rejection_remains_visible_without_counting_activity() {
        let mut view = ActivityView::new("Test: subscription open".into());
        view.reject(trivzor_core::ParseError::InvalidSource);
        assert_eq!(view.examined, 1);
        assert_eq!(view.observed, 0);
        assert!(view.text().contains("Live rejected: 1"));
        assert!(view.text().contains("Coverage incomplete"));
    }

    #[test]
    fn startup_history_is_independent_of_live_observations() {
        let mut view = ActivityView::new("Test: coverage unknown".into());
        view.startup_history = "Examined: 128 | Observations: 24 | Rejected: 1".into();
        view.terminal_history = "Terminal Services sample: 8+".into();
        assert_eq!(view.observed, 0);
        assert_eq!(view.examined, 0);
        assert!(view.recent.is_empty());
        assert_eq!(view.health_events, [0; 4]);
        let text = view.text();
        assert!(text.contains("LIVE ACTIVITY (this run)"));
        assert!(text.contains("STARTUP HISTORY (separate bounded sample)"));
        assert!(text.contains("Not added to live counts or used as recovery."));
        assert!(text.contains("Terminal Services sample: 8+"));
        assert!(text.contains("Terminal Services live records (v0, this run, separate counts):"));
        assert!(text.contains("WinRM / WMI live records (v0, this run, separate counts):"));
        assert!(text.contains("not open"));
    }

    #[test]
    fn audit_worker_result_and_failure_states() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let deadline = Instant::now() + Duration::from_secs(10);
        assert!(
            poll_check(
                &receiver,
                deadline,
                ("System audit policy", "Политика аудита")
            )
            .is_none()
        );
        sender.send("policy snapshot".into()).unwrap();
        assert_eq!(
            poll_check(
                &receiver,
                deadline,
                ("System audit policy", "Политика аудита")
            )
            .as_deref(),
            Some("policy snapshot")
        );
        assert!(
            poll_check(
                &receiver,
                Instant::now(),
                ("System audit policy", "Политика аудита")
            )
            .unwrap()
            .contains("timed out")
        );
        drop(sender);
        assert!(
            poll_check(
                &receiver,
                deadline,
                ("System audit policy", "Политика аудита")
            )
            .unwrap()
            .contains("worker ended")
        );
    }

    #[test]
    fn native_hidden_window_and_bounded_activity() {
        let window = Window::new().expect("native window");
        let mut view = ActivityView::new("Test: coverage unknown".into());
        for record_id in 1..=100 {
            view.observe(Observation {
                record_id,
                logged_utc: None,
                event_id: 4625,
                activity: Activity::NetworkLogonFailed,
                audit_outcome: AuditOutcome::Failure,
                endpoint_hint: EndpointHint::None,
                source_hint: SourceHint::Unknown,
            });
        }
        assert_eq!(view.recent.len(), HISTORY_LIMIT);
        assert_eq!(view.recent.front().unwrap().record_id, 77);
        assert_eq!(view.observed, 100);
        let text = view.text();
        assert!(text.contains("Coverage: unknown"));
        window.set_text(&text).expect("native read-only control");
        // SAFETY: live same-thread child, read text length only.
        assert_eq!(
            unsafe { GetWindowTextLengthW(window.content) } as usize,
            text.encode_utf16().count()
        );
    }

    #[test]
    fn health_notice_survives_history_eviction_and_worker_completion() {
        let mut view = ActivityView::new("Test: coverage unknown".into());
        for (record_id, event_id, activity) in [
            (1, 4719, Activity::AuditPolicyChanged),
            (2, 1102, Activity::AuditLogCleared),
            (3, 1101, Activity::AuditEventsDropped),
            (4, 1100, Activity::EventLogShutdown),
        ] {
            view.observe(Observation {
                record_id,
                logged_utc: None,
                event_id,
                activity,
                audit_outcome: AuditOutcome::Unknown,
                endpoint_hint: EndpointHint::None,
                source_hint: SourceHint::Unknown,
            });
        }
        for record_id in 5..=100 {
            view.observe(Observation {
                record_id,
                logged_utc: None,
                event_id: 4625,
                activity: Activity::NetworkLogonFailed,
                audit_outcome: AuditOutcome::Failure,
                endpoint_hint: EndpointHint::None,
                source_hint: SourceHint::Unknown,
            });
        }
        view.audit_status = "Startup worker completed".into();
        assert_eq!(view.health_events, [1; 4]);
        assert!(view.audit_stale);
        assert!(view.recent.iter().all(|item| item.event_id == 4625));
        let text = view.text();
        assert!(text.contains("startup policy snapshot may be stale"));
        assert!(text.contains("policy changes=1 log cleared=1 audit loss=1 service shutdown=1"));
        assert!(text.contains("Coverage: unknown"));
    }

    #[test]
    fn recovery_budget_is_finite_and_never_early() {
        let mut recovery = Recovery::default();
        let now = Instant::now();
        assert_eq!(recovery.wait_timeout(now, INFINITE), INFINITE);
        for (index, delay) in RETRY_DELAYS.into_iter().enumerate() {
            assert_eq!(recovery.schedule(now), Some(delay));
            assert_eq!(
                recovery.wait_timeout(now, INFINITE),
                delay.as_millis() as u32
            );
            assert!(!recovery.take_due(now + delay - Duration::from_millis(1)));
            assert!(recovery.take_due(now + delay));
            assert!(!recovery.take_due(now + delay));
            assert_eq!(recovery.attempts, index + 1);
        }
        assert_eq!(recovery.schedule(now), None);
        assert!(!recovery.take_due(now + Duration::from_secs(60)));
        assert_eq!(recovery.wait_timeout(now, INFINITE), INFINITE);
    }

    #[test]
    fn permission_denial_stops_recovery_without_clearing_gap() {
        let mut view = ActivityView::new("Test: coverage unknown".into());
        let mut sensor = None;
        let now = Instant::now();
        view.stop_sensor(&mut sensor, &io::Error::from_raw_os_error(5), now);
        assert!(view.recovery.deadline.is_none());
        assert_eq!(view.recovery.attempts, 0);
        assert_eq!(view.recovery.interruptions, 1);
        assert!(view.audit_stale);
        assert!(!view.poll_recovery(&mut sensor, now + Duration::from_secs(60)));
        assert!(view.text().contains("Automatic recovery stopped"));
        assert!(view.text().contains("Coverage: unknown"));
    }
}
