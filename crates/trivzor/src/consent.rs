//! Current-user Windows capability usage records; not device capture.
use crate::snapshot::wide;
use std::fmt::Write as _;
use std::{io, ptr};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, FILETIME, SYSTEMTIME,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, RRF_RT_REG_QWORD, RegCloseKey, RegEnumKeyExW, RegGetValueW,
    RegOpenKeyExW,
};
use windows_sys::Win32::System::Time::{
    DYNAMIC_TIME_ZONE_INFORMATION, FileTimeToSystemTime, GetDynamicTimeZoneInformation,
    SystemTimeToFileTime, SystemTimeToTzSpecificLocalTimeEx, TIME_ZONE_ID_INVALID,
};

const ROOT: &str =
    r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";
const LIMIT: u32 = 128;
const MAX_SHOWN: usize = 6;
const MAX_FILETIME: u64 = 2_650_467_743_999_999_999; // End of year 9999.
const START: &str = "LastUsedTimeStart";
const STOP: &str = "LastUsedTimeStop";

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: owned key returned by RegOpenKeyExW, not the predefined root.
        unsafe { RegCloseKey(self.0) };
    }
}

fn open(parent: HKEY, name: &str) -> io::Result<Option<Key>> {
    let name = wide(name);
    let mut key = ptr::null_mut();
    // SAFETY: live parent, NUL-terminated name and writable key; read only.
    let status = unsafe { RegOpenKeyExW(parent, name.as_ptr(), 0, KEY_READ, &mut key) };
    match status {
        ERROR_FILE_NOT_FOUND => Ok(None),
        ERROR_SUCCESS if !key.is_null() => Ok(Some(Key(key))),
        ERROR_SUCCESS => Err(io::Error::other("missing registry handle")),
        other => Err(io::Error::from_raw_os_error(other as i32)),
    }
}

fn value(key: &Key, name: &str) -> io::Result<Option<u64>> {
    let name = wide(name);
    let mut number = 0u64;
    let mut size = 8u32;
    // SAFETY: owned key, fixed value name, exact bounded QWORD output.
    let status = unsafe {
        RegGetValueW(
            key.0,
            ptr::null(),
            name.as_ptr(),
            RRF_RT_REG_QWORD,
            ptr::null_mut(),
            (&mut number as *mut u64).cast(),
            &mut size,
        )
    };
    match status {
        ERROR_FILE_NOT_FOUND => Ok(None),
        ERROR_SUCCESS if size == 8 => Ok(Some(number)),
        ERROR_SUCCESS => Err(io::Error::other("invalid QWORD size")),
        other => Err(io::Error::from_raw_os_error(other as i32)),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Usage {
    None,
    Open(u64),
    Ended(u64, u64),
    Invalid,
}

fn classify(start: Option<u64>, stop: Option<u64>) -> Usage {
    match (start, stop) {
        (None | Some(0), None | Some(0)) => Usage::None,
        (Some(a), Some(0)) if (1..=MAX_FILETIME).contains(&a) => Usage::Open(a),
        (Some(a), Some(b))
            if (1..=MAX_FILETIME).contains(&a) && (a..=MAX_FILETIME).contains(&b) =>
        {
            Usage::Ended(a, b)
        }
        _ => Usage::Invalid,
    }
}

fn label(name: &str, desktop: bool) -> Option<String> {
    let name = if desktop {
        name.rsplit('#').next()?
    } else {
        name
    };
    if name.is_empty()
        || name.len() > 255
        || name.contains(['\\', '/', ':', '#'])
        || name.chars().any(|c| {
            c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
    {
        return None;
    }
    Some(name.to_owned())
}

fn current_zone() -> Option<DYNAMIC_TIME_ZONE_INFORMATION> {
    let mut zone = DYNAMIC_TIME_ZONE_INFORMATION::default();
    // SAFETY: writable initialized structure; read-only Windows time-zone query.
    let result = unsafe { GetDynamicTimeZoneInformation(&mut zone) };
    (result != TIME_ZONE_ID_INVALID).then_some(zone)
}

fn ticks(time: &SYSTEMTIME) -> Option<u64> {
    let mut file = FILETIME::default();
    // SAFETY: initialized SYSTEMTIME and writable FILETIME.
    (unsafe { SystemTimeToFileTime(time, &mut file) } != 0)
        .then_some((u64::from(file.dwHighDateTime) << 32) | u64::from(file.dwLowDateTime))
}

fn clock_text(time: &SYSTEMTIME) -> String {
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        time.wYear, time.wMonth, time.wDay, time.wHour, time.wMinute, time.wSecond
    )
}

fn offset_minutes(utc: u64, local: u64) -> Option<i32> {
    let delta = i128::from(local) - i128::from(utc);
    const TICKS_PER_MINUTE: i128 = 600_000_000;
    if delta % TICKS_PER_MINUTE != 0 {
        return None;
    }
    let minutes = i32::try_from(delta / TICKS_PER_MINUTE).ok()?;
    (-24 * 60..=24 * 60).contains(&minutes).then_some(minutes)
}

fn local_label(time: &SYSTEMTIME, minutes: i32) -> String {
    let sign = if minutes < 0 { '-' } else { '+' };
    let absolute = minutes.unsigned_abs();
    format!(
        "{} UTC{sign}{:02}:{:02}",
        clock_text(time),
        absolute / 60,
        absolute % 60
    )
}

fn display_time(value: u64, zone: Option<&DYNAMIC_TIME_ZONE_INFORMATION>) -> Option<String> {
    let file = FILETIME {
        dwLowDateTime: value as u32,
        dwHighDateTime: (value >> 32) as u32,
    };
    let mut utc = SYSTEMTIME::default();
    // SAFETY: initialized FILETIME and writable SYSTEMTIME.
    if unsafe { FileTimeToSystemTime(&file, &mut utc) } == 0 {
        return None;
    }
    if let Some(zone) = zone {
        let mut local = SYSTEMTIME::default();
        // SAFETY: valid captured time-zone data and initialized UTC/output.
        if unsafe { SystemTimeToTzSpecificLocalTimeEx(zone, &utc, &mut local) } != 0 {
            // Interpret both calendar values as UTC solely to derive the offset.
            if let Some(minutes) = ticks(&utc)
                .zip(ticks(&local))
                .and_then(|(a, b)| offset_minutes(a, b))
            {
                return Some(local_label(&local, minutes));
            }
        }
    }
    Some(format!("{} UTC", clock_text(&utc)))
}

type RowTimes = (Option<String>, Option<String>);

#[derive(Default)]
struct Sample {
    present: bool,
    incomplete: bool,
    open: usize,
    ended: usize,
    invalid: usize,
    rows: Vec<(String, Usage)>,
}

impl Sample {
    fn record(&mut self, key: &Key, name: &str, desktop: bool) {
        // Re-read both values to reject a detected concurrent update.
        let pair = || Ok::<_, io::Error>((value(key, START)?, value(key, STOP)?));
        let usage = match (pair(), pair()) {
            (Ok(a), Ok(b)) if a == b => classify(a.0, a.1),
            _ => Usage::Invalid,
        };
        match usage {
            Usage::None => return,
            Usage::Invalid => {
                self.invalid += 1;
                self.incomplete = true;
                return;
            }
            Usage::Open(_) => self.open += 1,
            Usage::Ended(_, _) => self.ended += 1,
        }
        let Some(name) = label(name, desktop) else {
            self.invalid += 1;
            self.incomplete = true;
            return;
        };
        self.rows.push((name, usage));
    }

    fn enumerate(&mut self, root: &Key, desktop: bool) {
        for index in 0..=LIMIT {
            let mut buffer = [0u16; 256];
            let mut length = buffer.len() as u32;
            // SAFETY: owned key, writable bounded UTF-16 buffer and length.
            let status = unsafe {
                RegEnumKeyExW(
                    root.0,
                    index,
                    buffer.as_mut_ptr(),
                    &mut length,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if status == ERROR_NO_MORE_ITEMS {
                return;
            }
            if status != ERROR_SUCCESS || index == LIMIT || length as usize >= buffer.len() {
                self.incomplete = true;
                return;
            }
            let Ok(name) = String::from_utf16(&buffer[..length as usize]) else {
                self.incomplete = true;
                continue;
            };
            if !desktop && name.eq_ignore_ascii_case("NonPackaged") {
                continue;
            }
            if name.contains('\\') {
                self.incomplete = true;
                continue;
            }
            match open(root.0, &name) {
                Ok(Some(key)) => self.record(&key, &name, desktop),
                _ => self.incomplete = true,
            }
        }
    }

    fn read(path: &str) -> Self {
        let mut sample = Self::default();
        let root = match open(HKEY_CURRENT_USER, path) {
            Ok(Some(root)) => root,
            Ok(None) => return sample,
            Err(_) => {
                sample.incomplete = true;
                return sample;
            }
        };
        sample.present = true;
        sample.enumerate(&root, false);
        match open(root.0, "NonPackaged") {
            Ok(Some(key)) => sample.enumerate(&key, true),
            Ok(None) => {}
            Err(_) => sample.incomplete = true,
        }
        sample.rows.sort_by_key(|(_, usage)| match usage {
            Usage::Open(start) => (0, std::cmp::Reverse(*start)),
            Usage::Ended(start, _) => (1, std::cmp::Reverse(*start)),
            _ => (2, std::cmp::Reverse(0)),
        });
        sample.rows.truncate(MAX_SHOWN);
        sample
    }

    fn counts(&self, device: &str) -> String {
        let state = if self.incomplete {
            "partial"
        } else if self.present {
            "sampled"
        } else {
            "missing"
        };
        format!(
            "{device}: state={state} open_records={} ended_records={} invalid={}",
            self.open, self.ended, self.invalid
        )
    }

    fn row_times(&self, zone: Option<&DYNAMIC_TIME_ZONE_INFORMATION>) -> Vec<RowTimes> {
        self.rows
            .iter()
            .map(|(_, usage)| match usage {
                Usage::Open(start) => (display_time(*start, zone), None),
                Usage::Ended(start, stop) => {
                    (display_time(*start, zone), display_time(*stop, zone))
                }
                _ => (None, None),
            })
            .collect()
    }

    fn display_rows(&self, title: &str, limit: usize, times: &[RowTimes]) -> String {
        let state = if self.incomplete {
            crate::tr!("partial or unavailable", "неполная выборка или недоступно")
        } else if self.present {
            crate::tr!("sampled", "выборка получена")
        } else {
            crate::tr!("source missing", "источник отсутствует")
        };
        let mut text = crate::trf!(
            "{title}: {state}; open records={}, ended records={}, invalid={}\r\n",
            "{title}: {state}; записи без окончания={}, завершённые={}, некорректные={}\r\n",
            self.open,
            self.ended,
            self.invalid
        );
        for (index, (name, usage)) in self.rows.iter().take(limit).enumerate() {
            let time = |end: bool| {
                times
                    .get(index)
                    .and_then(|pair| {
                        if end {
                            pair.1.as_deref()
                        } else {
                            pair.0.as_deref()
                        }
                    })
                    .unwrap_or(crate::tr!("unknown time", "неизвестное время"))
            };
            let row = match usage {
                Usage::Open(_) => crate::trf!(
                    "{name}: Windows start {}, stop=0 (may be stale)",
                    "{name}: начало по данным Windows {}, окончание не записано (запись может устареть)",
                    time(false)
                ),
                Usage::Ended(_, _) => format!("{name}: {} — {}", time(false), time(true)),
                _ => continue,
            };
            let _ = write!(text, "{row}\r\n");
        }
        if self.open + self.ended > self.rows.len().min(limit) {
            text.push_str(crate::tr!(
                "Additional records omitted from this view.\r\n",
                "Дополнительные записи не показаны в этом разделе.\r\n"
            ));
        }
        text
    }
}

fn read() -> [Sample; 2] {
    ["webcam", "microphone"].map(|capability| Sample::read(&format!(r"{ROOT}\{capability}")))
}

pub(crate) fn sample_display() -> crate::localization::Localized {
    let [camera, microphone] = read();
    let zone = current_zone();
    let camera_times = camera.row_times(zone.as_ref());
    let microphone_times = microphone.row_times(zone.as_ref());
    crate::localization::Localized::render(|| {
        format!(
            "{}\r\n{}\r\n{}",
            camera.display_rows(crate::tr!("Camera", "Камера"), MAX_SHOWN, &camera_times),
            microphone.display_rows(
                crate::tr!("Microphone", "Микрофон"),
                MAX_SHOWN,
                &microphone_times
            ),
            crate::tr!(
                "Windows ConsentStore records for the current user; not proof of recording or current use. Coverage unknown.",
                "Записи Windows ConsentStore текущего пользователя; не доказательство записи или текущего использования. Покрытие неизвестно."
            )
        )
    })
    .with_overview(|| {
        format!(
            "{}{}{}",
            camera.display_rows(crate::tr!("Camera", "Камера"), 1, &camera_times),
            microphone.display_rows(crate::tr!("Microphone", "Микрофон"), 1, &microphone_times),
            crate::tr!(
                "Windows usage records; may be stale or incomplete. Not proof of current use or recording.",
                "Записи Windows; могут быть устаревшими или неполными. Не доказательство текущего использования или записи."
            )
        )
    })
}

pub(crate) fn run() -> io::Result<()> {
    let [camera, microphone] = read();
    println!("{}", camera.counts("camera"));
    println!("{}", microphone.counts("microphone"));
    println!("ConsentStore records only; coverage unknown.");
    if camera.incomplete || microphone.incomplete || !camera.present || !microphone.present {
        return Err(io::Error::other(
            "ConsentStore sample incomplete or missing",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Registry::{
        KEY_WRITE, REG_CREATED_NEW_KEY, REG_OPTION_NON_VOLATILE, REG_QWORD, RegCreateKeyExW,
        RegDeleteTreeW, RegSetValueExW,
    };

    #[test]
    fn timestamp_pairs_fail_closed() {
        assert_eq!(classify(None, None), Usage::None);
        assert_eq!(classify(Some(1), Some(0)), Usage::Open(1));
        assert_eq!(classify(Some(1), Some(2)), Usage::Ended(1, 2));
        for pair in [
            (Some(2), Some(1)),
            (Some(1), None),
            (None, Some(1)),
            (Some(u64::MAX), Some(0)),
        ] {
            assert_eq!(classify(pair.0, pair.1), Usage::Invalid);
        }
    }

    #[test]
    fn timestamp_display_preserves_utc_fallback_and_explicit_offsets() {
        let instant = SYSTEMTIME {
            wYear: 2026,
            wMonth: 12,
            wDay: 16,
            wHour: 23,
            wMinute: 45,
            ..Default::default()
        };
        let value = ticks(&instant).expect("valid fixture instant");
        assert_eq!(
            display_time(value, None).as_deref(),
            Some("2026-12-16 23:45:00 UTC")
        );
        assert_eq!(offset_minutes(0, 1), None);
        assert_eq!(offset_minutes(0, 600_000_000 * 1500), None);
        assert_eq!(offset_minutes(0, 600_000_000 * 330), Some(330));
        assert_eq!(offset_minutes(600_000_000 * 210, 0), Some(-210));
        assert_eq!(local_label(&instant, -210), "2026-12-16 23:45:00 UTC-03:30");
        let zone = current_zone().expect("host time-zone query");
        let rendered = display_time(value, Some(&zone)).expect("host local time");
        assert!(
            rendered.contains(" UTC+") || rendered.contains(" UTC-"),
            "valid host conversion must include the offset"
        );
        assert_eq!(
            classify(Some(value), Some(value)),
            Usage::Ended(value, value)
        );
    }

    #[test]
    fn labels_do_not_retain_paths() {
        assert_eq!(
            label("C:#Users#Private#app.exe", true).as_deref(),
            Some("app.exe")
        );
        assert!(label("C:\\Private\\app.exe", false).is_none());
        assert!(label("app\u{202e}.exe", true).is_none());
        assert_eq!(label("Package_abc", false).as_deref(), Some("Package_abc"));
    }

    #[test]
    fn native_owned_registry_usage_fixture() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = format!(
            r"Software\TrivzorConsentFixture-{}-{nonce}",
            std::process::id()
        );
        fn create(parent: HKEY, path: &str) -> Key {
            let path = wide(path);
            let mut key = ptr::null_mut();
            let mut disposition = 0;
            // SAFETY: unique owned test key; initialized outputs and name.
            let status = unsafe {
                RegCreateKeyExW(
                    parent,
                    path.as_ptr(),
                    0,
                    ptr::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_WRITE,
                    ptr::null(),
                    &mut key,
                    &mut disposition,
                )
            };
            assert_eq!(status, ERROR_SUCCESS);
            let key = Key(key);
            assert_eq!(disposition, REG_CREATED_NEW_KEY);
            key
        }
        fn set(key: &Key, name: &str, value: u64) {
            let name = wide(name);
            let bytes = value.to_le_bytes();
            // SAFETY: owned fixture key, eight initialized QWORD bytes.
            assert_eq!(
                unsafe { RegSetValueExW(key.0, name.as_ptr(), 0, REG_QWORD, bytes.as_ptr(), 8) },
                ERROR_SUCCESS
            );
        }
        let root = create(HKEY_CURRENT_USER, &path);
        struct Cleanup(Vec<u16>);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if !self.0.is_empty() {
                    // SAFETY: unique owned test subtree, no ConsentStore writes.
                    unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, self.0.as_ptr()) };
                }
            }
        }
        let mut cleanup = Cleanup(wide(&path));
        let sample = Sample::read(&path);
        assert!(sample.present && !sample.incomplete && sample.rows.is_empty());
        let packaged = create(root.0, "TestPackage_abc");
        let desktop = create(root.0, "NonPackaged");
        let app = create(desktop.0, "C:#Private#fixture.exe");
        let bad = create(root.0, "Malformed");
        let start = 132_000_000_000_000_000;
        set(&packaged, START, start);
        set(&packaged, STOP, start + 10_000_000);
        set(&app, START, start);
        set(&app, STOP, 0);
        set(&bad, START, start);
        let sample = Sample::read(&path);
        assert!(sample.present && sample.incomplete);
        assert_eq!((sample.open, sample.ended, sample.invalid), (1, 1, 1));
        assert_eq!(sample.rows[0], ("fixture.exe".into(), Usage::Open(start)));
        assert_eq!(
            sample.rows[1],
            (
                "TestPackage_abc".into(),
                Usage::Ended(start, start + 10_000_000)
            )
        );
        let times = sample.row_times(None);
        assert!(
            !sample
                .display_rows("Camera", MAX_SHOWN, &times)
                .contains("Private")
        );
        assert!(!sample.counts("camera").contains("fixture.exe"));
        set(&app, STOP, start + 20_000_000);
        let sample = Sample::read(&path);
        assert_eq!((sample.open, sample.ended, sample.invalid), (0, 2, 1));
        drop((bad, app, desktop, packaged, root));
        // SAFETY: exact unique test subtree, all owned handles closed.
        assert_eq!(
            unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, cleanup.0.as_ptr()) },
            ERROR_SUCCESS
        );
        cleanup.0.clear();
        assert!(!Sample::read(&path).present);
    }
}
