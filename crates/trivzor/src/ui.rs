use crate::snapshot::wide;
use crate::subscription::{Read, Subscription};
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::{io, ptr};
use trivzor_core::Observation;
use windows_sys::Win32::Foundation::{
    HINSTANCE, HWND, LPARAM, LRESULT, RECT, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{COLOR_WINDOW, DEFAULT_GUI_FONT, GetStockObject};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::INFINITE;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const HISTORY_LIMIT: usize = 24;
const BATCH_LIMIT: usize = 32;
const CONTENT_ID: i32 = 1;

struct Window {
    instance: HINSTANCE,
    class: Vec<u16>,
    top: HWND,
    content: HWND,
}

impl Drop for Window {
    fn drop(&mut self) {
        // SAFETY: this window and its class belong to the current thread. Destroy
        // the parent (which destroys its child) before unregistering the class.
        unsafe {
            if !self.top.is_null() && IsWindow(self.top) != 0 {
                DestroyWindow(self.top);
            }
            UnregisterClassW(self.class.as_ptr(), self.instance);
        }
    }
}

fn resize(top: HWND, content: HWND) {
    let mut bounds = RECT::default();
    // SAFETY: called with the live parent and child on their owning thread.
    unsafe {
        if GetClientRect(top, &mut bounds) != 0 {
            MoveWindow(
                content,
                12,
                12,
                (bounds.right - bounds.left).saturating_sub(24).max(0),
                (bounds.bottom - bounds.top).saturating_sub(24).max(0),
                1,
            );
        }
    }
}

unsafe extern "system" fn window_proc(
    top: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_SIZE => {
            // SAFETY: Windows supplied the live top-level window for this callback.
            let child = unsafe { GetDlgItem(top, CONTENT_ID) };
            if !child.is_null() {
                resize(top, child);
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

impl Window {
    fn new() -> io::Result<Self> {
        let class = wide("TrivzorM0Window");
        // SAFETY: null requests the current executable module. The cursor is shared;
        // the encoded COLOR_WINDOW class background is managed by the system.
        let instance = unsafe { GetModuleHandleW(ptr::null()) };
        if instance.is_null() {
            return Err(io::Error::last_os_error());
        }
        let wc = WNDCLASSW {
            lpfnWndProc: Some(window_proc),
            hInstance: instance,
            lpszClassName: class.as_ptr(),
            hCursor: unsafe { LoadCursorW(ptr::null_mut(), IDC_ARROW) },
            hbrBackground: (COLOR_WINDOW as usize + 1) as _,
            ..Default::default()
        };
        // SAFETY: initialized class with a static callback and live NUL-terminated name.
        if unsafe { RegisterClassW(&wc) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut window = Self {
            instance,
            class,
            top: ptr::null_mut(),
            content: ptr::null_mut(),
        };
        let title = wide("Trivzor | Activity and coverage (M0)");
        // SAFETY: registered class, live title, valid module, no creation parameter.
        window.top = unsafe {
            CreateWindowExW(
                0,
                window.class.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPEDWINDOW,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                760,
                520,
                ptr::null_mut(),
                ptr::null_mut(),
                instance,
                ptr::null(),
            )
        };
        if window.top.is_null() {
            return Err(io::Error::last_os_error());
        }
        let edit = wide("EDIT");
        // SAFETY: predefined edit class; child ID, live parent and no creation payload.
        window.content = unsafe {
            CreateWindowExW(
                WS_EX_CLIENTEDGE,
                edit.as_ptr(),
                ptr::null(),
                WS_CHILD
                    | WS_VISIBLE
                    | WS_TABSTOP
                    | WS_VSCROLL
                    | ES_MULTILINE as u32
                    | ES_READONLY as u32
                    | ES_AUTOVSCROLL as u32,
                0,
                0,
                0,
                0,
                window.top,
                CONTENT_ID as usize as _,
                instance,
                ptr::null(),
            )
        };
        if window.content.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: live child and stock font; shared font remains valid.
        unsafe {
            let font = GetStockObject(DEFAULT_GUI_FONT);
            if !font.is_null() {
                SendMessageW(window.content, WM_SETFONT, font as usize, 1);
            }
        }
        resize(window.top, window.content);
        Ok(window)
    }

    fn set_text(&self, text: &str) -> io::Result<()> {
        let text = wide(text);
        // SAFETY: same-thread live read-only edit control; input valid for the call.
        if unsafe { SetWindowTextW(self.content, text.as_ptr()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn show(&self) {
        // SAFETY: live top-level window and child on the owning thread.
        unsafe {
            ShowWindow(self.top, SW_SHOW);
            SetFocus(self.content);
        }
    }
}

struct ActivityView {
    status: String,
    examined: u64,
    observed: u64,
    recent: VecDeque<Observation>,
}

impl ActivityView {
    fn new(status: String) -> Self {
        Self {
            status,
            examined: 0,
            observed: 0,
            recent: VecDeque::with_capacity(HISTORY_LIMIT),
        }
    }

    fn observe(&mut self, item: Observation) {
        self.examined = self.examined.saturating_add(1);
        self.observed = self.observed.saturating_add(1);
        if self.recent.len() == HISTORY_LIMIT {
            self.recent.pop_front();
        }
        self.recent.push_back(item);
    }

    fn text(&self) -> String {
        let mut text = format!(
            "TRIVZOR  |  ACTIVITY AND COVERAGE\r\n\r\n             {}\r\n             Coverage: unknown. Audit settings and event loss are not verified.\r\n             Remote origin, screen capture and keyboard interception: unverified.\r\n             No observations does not mean no activity.\r\n\r\n             Examined: {}   Observations: {}   Recent: {} / {}\r\n             Future events only. No persistent history or active response.\r\n\r\n",
            self.status,
            self.examined,
            self.observed,
            self.recent.len(),
            HISTORY_LIMIT
        );
        for item in self.recent.iter().rev() {
            let _ = write!(
                text,
                "#{}  Event {}  {:?}\r\n  Audit: {:?} | Endpoint: {:?} | Source: {:?}\r\n",
                item.record_id,
                item.event_id,
                item.activity,
                item.audit_outcome,
                item.endpoint_hint,
                item.source_hint
            );
        }
        text
    }
}

pub(crate) fn run() -> io::Result<()> {
    let window = Window::new()?;
    let (mut subscription, status) = match Subscription::open() {
        Ok(value) => (Some(value), "Security subscription open.".to_owned()),
        Err(error) => (None, format!("Security subscription unavailable: {error}")),
    };
    let mut view = ActivityView::new(status);
    window.set_text(&view.text())?;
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
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        let mut processed = 0;
        let mut dirty = false;
        let mut failure = None;
        if let Some(sensor) = &subscription {
            for _ in 0..BATCH_LIMIT {
                match sensor.poll() {
                    Ok(Read::Empty) => break,
                    Ok(Read::Ignored) => {
                        view.examined = view.examined.saturating_add(1);
                    }
                    Ok(Read::Observed(item)) => view.observe(item),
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
            subscription = None;
            view.status = format!("Security subscription stopped; incomplete coverage: {error}");
            dirty = true;
        }
        if dirty {
            window.set_text(&view.text())?;
        }
        if processed == BATCH_LIMIT || messages == BATCH_LIMIT {
            // Drain in bounded batches so input and close remain responsive under bursts.
            continue;
        }
        let signal = subscription.as_ref().map(Subscription::signal_handle);
        let (count, handles) = match &signal {
            Some(handle) => (1, ptr::from_ref(handle)),
            None => (0, ptr::null()),
        };
        // SAFETY: zero or one live borrowed signal, current thread message queue.
        // A low-frequency health check catches signaling failures; messages and
        // the subscription signal normally wake the UI immediately.
        let timeout = if count == 0 { INFINITE } else { 2000 };
        let result = unsafe {
            MsgWaitForMultipleObjectsEx(count, handles, timeout, QS_ALLINPUT, MWMO_INPUTAVAILABLE)
        };
        if result == WAIT_FAILED {
            return Err(io::Error::last_os_error());
        }
        if result != WAIT_OBJECT_0 && result != WAIT_OBJECT_0 + count && result != WAIT_TIMEOUT {
            return Err(io::Error::other("unexpected UI wait result"));
        }
    }
}

#[cfg(test)]
pub(crate) fn assert_live_observation(item: Observation) {
    let window = Window::new().expect("native window for live fixture");
    let id = item.record_id;
    let mut view = ActivityView::new("Live fixture: coverage unknown".into());
    view.observe(item);
    let text = view.text();
    assert!(text.contains(&format!("#{id}  Event 4625")));
    window.set_text(&text).expect("native live observation");
    // SAFETY: live same-thread child, read text length only.
    assert_eq!(
        unsafe { GetWindowTextLengthW(window.content) } as usize,
        text.encode_utf16().count()
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use trivzor_core::{Activity, AuditOutcome, EndpointHint, SourceHint};

    #[test]
    fn native_hidden_window_and_bounded_activity() {
        let window = Window::new().expect("native window");
        let mut view = ActivityView::new("Test: coverage unknown".into());
        for record_id in 1..=100 {
            view.observe(Observation {
                record_id,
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
}
