//! Optional documented Windows 10 DPI APIs; older builds retain OS scaling.
//! Resolve only from the already-loaded User32 module, never from a search path.
use std::ffi::c_void;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

const BASE: u32 = 96;
type GetWindowDpi = unsafe extern "system" fn(HWND) -> u32;
type SetThreadContext = unsafe extern "system" fn(*mut c_void) -> *mut c_void;

#[derive(Default)]
struct Api {
    get_window_dpi: Option<GetWindowDpi>,
    set_thread_context: Option<SetThreadContext>,
}

fn api() -> &'static Api {
    static API: OnceLock<Api> = OnceLock::new();
    API.get_or_init(|| {
        let name = crate::snapshot::wide("user32.dll");
        // SAFETY: User32 is already imported; this does not load a DLL.
        let module = unsafe { GetModuleHandleW(name.as_ptr()) };
        if module.is_null() {
            return Api::default();
        }
        // SAFETY: exact documented export names and signatures. Missing
        // exports on older Windows are handled without OS setting changes.
        unsafe {
            Api {
                get_window_dpi: GetProcAddress(module, c"GetDpiForWindow".as_ptr().cast())
                    .map(|proc| std::mem::transmute::<_, GetWindowDpi>(proc)),
                set_thread_context: GetProcAddress(
                    module,
                    c"SetThreadDpiAwarenessContext".as_ptr().cast(),
                )
                .map(|proc| std::mem::transmute::<_, SetThreadContext>(proc)),
            }
        }
    })
}

// Enter before creating desktop windows and restore after teardown.
pub(crate) struct Scope {
    previous: *mut c_void,
}

impl Scope {
    pub(crate) fn enter() -> Self {
        let previous = api()
            .set_thread_context
            .map_or(std::ptr::null_mut(), |set| {
                // SAFETY: documented PER_MONITOR_AWARE_V2 pseudo-handle (-4).
                // Unsupported context returns NULL; keep the existing mode.
                unsafe { set(-4isize as *mut c_void) }
            });
        Self { previous }
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        if !self.previous.is_null() {
            if let Some(set) = api().set_thread_context {
                // SAFETY: exact previous context from this thread's enter.
                unsafe { set(self.previous) };
            }
        }
    }
}

fn valid(dpi: u32) -> u32 {
    if (48..=768).contains(&dpi) { dpi } else { BASE }
}

pub(crate) fn current(window: HWND) -> u32 {
    // SAFETY: caller supplies own HWND; failed query returns zero.
    valid(
        api()
            .get_window_dpi
            .map_or(BASE, |get| unsafe { get(window) }),
    )
}

pub(crate) fn px(value: i32, dpi: u32) -> i32 {
    ((i64::from(value.max(0)) * i64::from(valid(dpi)) + 48) / i64::from(BASE))
        .min(i64::from(i32::MAX)) as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_dimensions_scale_with_rounding_and_invalid_fallback() {
        for (dpi, font, heading, nav) in [
            (96, 14, 22, 180),
            (120, 18, 28, 225),
            (144, 21, 33, 270),
            (192, 28, 44, 360),
        ] {
            assert_eq!(px(14, dpi), font);
            assert_eq!(px(22, dpi), heading);
            assert_eq!(px(180, dpi), nav);
        }
        assert_eq!(px(14, 0), 14);
        assert_eq!(px(14, u32::MAX), 14);
        assert_eq!(px(i32::MAX, 768), i32::MAX);
    }
}
