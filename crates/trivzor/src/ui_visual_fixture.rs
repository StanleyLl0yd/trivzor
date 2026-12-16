//! Hosted-only native window rendering, never part of a distributed binary.
use super::*;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, CreateDIBSection, DIB_RGB_COLORS,
    DeleteDC, GdiFlush, HBITMAP, HGDIOBJ, RDW_ALLCHILDREN, RDW_INVALIDATE, RDW_UPDATENOW,
    RedrawWindow, SelectObject,
};
use windows_sys::Win32::Storage::Xps::PrintWindow;

struct Surface {
    dc: HDC,
    bitmap: HBITMAP,
    previous: HGDIOBJ,
    pixels: *mut u8,
    length: usize,
}

impl Drop for Surface {
    fn drop(&mut self) {
        // SAFETY: private memory DC and bitmap owned by this fixture.
        unsafe {
            if !self.previous.is_null() && self.previous as isize != -1 {
                SelectObject(self.dc, self.previous);
            }
            DeleteDC(self.dc);
            if !self.bitmap.is_null() {
                DeleteObject(self.bitmap);
            }
        }
    }
}

impl Surface {
    fn new(width: i32, height: i32) -> io::Result<Self> {
        if !(320..=2400).contains(&width) || !(240..=1800).contains(&height) {
            return Err(io::Error::other("visual fixture dimensions outside bounds"));
        }
        let length = width as usize * height as usize * 4;
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width,
                biHeight: -height,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..Default::default()
            },
            ..Default::default()
        };
        // SAFETY: creates only a private memory DC, no screen pixels are read.
        let dc = unsafe { CreateCompatibleDC(ptr::null_mut()) };
        if dc.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut surface = Self {
            dc,
            bitmap: ptr::null_mut(),
            previous: ptr::null_mut(),
            pixels: ptr::null_mut(),
            length,
        };
        let mut bits = ptr::null_mut();
        // SAFETY: initialized 32-bit top-down DIB descriptor, no shared section.
        surface.bitmap =
            unsafe { CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, ptr::null_mut(), 0) };
        if surface.bitmap.is_null() || bits.is_null() {
            return Err(io::Error::last_os_error());
        }
        surface.pixels = bits.cast();
        // SAFETY: owned DC and bitmap, preserve the original selected object.
        surface.previous = unsafe { SelectObject(dc, surface.bitmap) };
        if surface.previous.is_null() || surface.previous as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: DIB storage is initialized here before any native rendering.
        unsafe { ptr::write_bytes(surface.pixels, 0, length) };
        Ok(surface)
    }

    fn render(&mut self, window: &Window) -> io::Result<&mut [u8]> {
        // SAFETY: exact same-thread fixture HWND, owned memory DC. PrintWindow
        // asks this native window to render itself, not the desktop or other apps.
        // No screen-capture fallback and no externally supplied HWND.
        if unsafe { PrintWindow(window.top, self.dc, 0) } == 0 || unsafe { GdiFlush() } == 0 {
            return Err(io::Error::other("owned native window render failed"));
        }
        // SAFETY: native drawing complete; DIB remains owned for this borrow.
        Ok(unsafe { std::slice::from_raw_parts_mut(self.pixels, self.length) })
    }
}

fn bmp(path: &Path, width: i32, height: i32, pixels: &[u8]) -> io::Result<()> {
    let length = u32::try_from(pixels.len()).map_err(io::Error::other)?;
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(b"BM")?;
    file.write_all(&(54 + length).to_le_bytes())?;
    file.write_all(&[0; 4])?;
    file.write_all(&54u32.to_le_bytes())?;
    file.write_all(&40u32.to_le_bytes())?;
    file.write_all(&width.to_le_bytes())?;
    file.write_all(&(-height).to_le_bytes())?;
    file.write_all(&1u16.to_le_bytes())?;
    file.write_all(&32u16.to_le_bytes())?;
    file.write_all(&0u32.to_le_bytes())?;
    file.write_all(&length.to_le_bytes())?;
    file.write_all(&[0; 16])?;
    file.write_all(pixels)?;
    file.sync_all()
}

fn save_window(window: &Window, theme: Theme, path: &Path) -> io::Result<()> {
    let mut rect = RECT::default();
    let mut pid = 0;
    // SAFETY: read-only geometry and owner query for our exact fixture HWND.
    if unsafe { GetWindowThreadProcessId(window.top, &mut pid) } == 0
        || pid != std::process::id()
        || unsafe { GetWindowRect(window.top, &mut rect) } == 0
    {
        return Err(io::Error::other(
            "visual fixture ownership or geometry invalid",
        ));
    }
    let width = rect.right.saturating_sub(rect.left);
    let height = rect.bottom.saturating_sub(rect.top);
    let mut surface = Surface::new(width, height)?;
    let pixels = surface.render(window)?;
    let palette = colors(theme).expect("explicit visual fixture theme");
    let mut counts = [0usize; 4];
    for pixel in pixels.as_chunks_mut::<4>().0 {
        let color = rgb(
            u32::from(pixel[2]),
            u32::from(pixel[1]),
            u32::from(pixel[0]),
        );
        for (index, expected) in [palette.canvas, palette.panel, palette.text, palette.accent]
            .into_iter()
            .enumerate()
        {
            if color == expected {
                counts[index] += 1;
            }
        }
        // Make the BMP opaque for consumers that interpret the reserved byte.
        pixel[3] = 255;
    }
    if counts[0] < 128 || counts[1] < 128 || counts[2] < 16 || counts[3] < 8 {
        return Err(io::Error::other(format!(
            "native visual fixture blank or palette incomplete: {counts:?}"
        )));
    }
    // Inspect the native card surfaces as well as the existing buttons.
    for id in metric_ids() {
        let mut child = RECT::default();
        // SAFETY: only geometry of the fixture's own native static control.
        if unsafe { GetWindowRect(GetDlgItem(window.top, id), &mut child) } == 0 {
            return Err(io::Error::other("metric geometry unavailable"));
        }
        let left = child.left - rect.left;
        let right = child.right - rect.left;
        let top = child.top - rect.top;
        let bottom = child.bottom - rect.top;
        if left < 0 || top < 0 || right > width || bottom > height || left >= right || top >= bottom
        {
            return Err(io::Error::other("metric outside fixture window"));
        }
        let mut panel = 0;
        let mut foreground = 0;
        for y in top..bottom {
            for x in left..right {
                let offset = (y as usize * width as usize + x as usize) * 4;
                let pixel = &pixels[offset..offset + 4];
                let color = rgb(
                    u32::from(pixel[2]),
                    u32::from(pixel[1]),
                    u32::from(pixel[0]),
                );
                if color == palette.panel {
                    panel += 1;
                }
                if color == palette.text {
                    foreground += 1;
                }
            }
        }
        if panel < (right - left) * (bottom - top) / 2 || foreground < 4 {
            return Err(io::Error::other(format!(
                "metric surface or text missing: id={id}, panel={panel}, foreground={foreground}"
            )));
        }
    }
    // Inspect each actual rendered native button, not just page-wide colors.
    let inset = crate::dpi::px(4, crate::dpi::current(window.top)).max(1);
    for id in theme_button_ids() {
        let mut button = RECT::default();
        // SAFETY: geometry of own fixture child only.
        if unsafe { GetWindowRect(GetDlgItem(window.top, id), &mut button) } == 0 {
            return Err(io::Error::other(
                "visual fixture button geometry unavailable",
            ));
        }
        let left = button.left - rect.left;
        let right = button.right - rect.left;
        let top = button.top - rect.top;
        let bottom = button.bottom - rect.top;
        if left < 0 || top < 0 || right > width || bottom > height || left >= right || top >= bottom
        {
            return Err(io::Error::other("visual fixture button outside window"));
        }
        let foreground = if id == NAV_START {
            palette.accent
        } else {
            palette.text
        };
        let mut panel = 0;
        let mut glyph_pixels = 0;
        for y in top..bottom {
            for x in left..right {
                let offset = (y as usize * width as usize + x as usize) * 4;
                let pixel = &pixels[offset..offset + 4];
                let color = rgb(
                    u32::from(pixel[2]),
                    u32::from(pixel[1]),
                    u32::from(pixel[0]),
                );
                if color == palette.panel {
                    panel += 1;
                }
                // Exclude the outer accent frame and the inset focus border.
                if color == foreground
                    && x > left + inset
                    && x < right - inset - 1
                    && y > top + inset
                    && y < bottom - inset - 1
                {
                    glyph_pixels += 1;
                }
            }
        }
        let area = (right - left) * (bottom - top);
        if panel < area / 2 || glyph_pixels < 4 {
            return Err(io::Error::other(format!(
                "native visual button palette or foreground incomplete: id={id}, panel={panel}, foreground={glyph_pixels}"
            )));
        }
    }
    bmp(path, width, height, pixels)?;
    println!(
        "Native own-window render: {width}x{height}; palette and button foreground present; synthetic data only"
    );
    Ok(())
}

#[test]
#[ignore = "disposable hosted native visual fixture only"]
fn native_visual_fixture() {
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    assert_eq!(
        std::env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted")
    );
    assert_eq!(std::env::var("TRIVZOR_CI_VISUAL").as_deref(), Ok("1"));
    let root = std::path::PathBuf::from(std::env::var_os("RUNNER_TEMP").expect("runner temp"))
        .join("trivzor-native-ui");
    std::fs::create_dir(&root).expect("fresh own visual artifact directory");
    let _dpi_scope = crate::dpi::Scope::enter();
    use crate::localization::Language;
    for (language, lang) in [(Language::English, "en"), (Language::Russian, "ru")] {
        crate::localization::initialize(Some(language));
        let window = Window::new().expect("native application window");
        let mut view = ActivityView::new(crate::localized!(
            "Visual test fixture — synthetic data, sensors inactive.",
            "Визуальный тест — синтетические данные, сенсоры выключены."
        ));
        view.session_status = crate::localized!(
            "RDP sessions: not sampled in visual fixture.",
            "RDP-сеансы: в визуальном тесте не проверяются."
        );
        view.smb_status = crate::localized!(
            "SMB sessions: not sampled in visual fixture.",
            "SMB-сеансы: в визуальном тесте не проверяются."
        );
        view.consent_status = crate::localized!(
            "Camera / microphone: not sampled in visual fixture.",
            "Камера / микрофон: в визуальном тесте не проверяются."
        );
        view.inventory_status = crate::localized!(
            "TCP and remote tools: not sampled in visual fixture.",
            "TCP и удалённые инструменты: в визуальном тесте не проверяются."
        );
        for (theme, name) in [(Theme::Light, "light"), (Theme::Dark, "dark")] {
            THEMES.with(|themes| {
                let mut themes = themes.borrow_mut();
                let state = themes
                    .get_mut(&(window.top as usize))
                    .expect("fixture appearance");
                assert!(!state.persist);
                state.choice = theme;
                state.language = Choice::from_language(Some(language));
            });
            repaint_theme(window.top, false);
            assert!(
                THEMES.with(|themes| themes.borrow()[&(window.top as usize)].palette.is_some())
            );
            window
                .render(&view, Page::Overview)
                .expect("real Overview renderer");
            window.show();
            // SAFETY: update only the same-thread native fixture and its children.
            unsafe {
                RedrawWindow(
                    window.top,
                    ptr::null(),
                    ptr::null_mut(),
                    RDW_INVALIDATE | RDW_UPDATENOW | RDW_ALLCHILDREN,
                );
            }
            save_window(
                &window,
                theme,
                &root.join(format!("overview-{lang}-{name}.bmp")),
            )
            .expect("native own-window visual evidence");
        }
    }
    std::fs::write(
        root.join("README.txt"),
        "Native Trivzor Window::new / render on hosted Windows. Own-window PrintWindow rendering, no desktop capture. Synthetic data, sensors inactive, not a released binary or physical client acceptance. Four Overview images (English/Russian, Light/Dark).\r\n",
    )
    .expect("visual evidence label");
}
