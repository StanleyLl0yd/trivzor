//! Bounded, read-only local server-session count. Never inspect client names.
use std::{io, ptr};
use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
use windows_sys::Win32::NetworkManagement::NetManagement::NetApiBufferFree;
use windows_sys::Win32::Storage::FileSystem::NetSessionEnum;

const PREFERRED_BYTES: u32 = 4096;

struct Buffer(*mut u8);

impl Drop for Buffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: owns the buffer returned by NetSessionEnum, including partial results.
            unsafe { NetApiBufferFree(self.0.cast()) };
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sample {
    Complete(u32),
    Partial(u32),
}

impl Sample {
    fn from_response(status: u32, entries: u32, buffer_present: bool) -> io::Result<Self> {
        if status != 0 && status != ERROR_MORE_DATA {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        if entries != 0 && !buffer_present {
            return Err(io::Error::other("missing server-session buffer"));
        }
        if status == ERROR_MORE_DATA {
            Ok(Self::Partial(entries))
        } else {
            Ok(Self::Complete(entries))
        }
    }

    fn display(self) -> String {
        let value = match self {
            Self::Complete(count) => count.to_string(),
            Self::Partial(count) => crate::trf!(
                "at least {count} (partial; more entries may exist)",
                "не менее {count} (неполная выборка; возможны другие записи)"
            ),
        };
        crate::trf!(
            "SMB server session entries (sampled state): {value}\r\nLast local sample; may include loopback and idle sessions. Not file activity, client identity or verified coverage.",
            "Сеансы SMB-сервера (последняя выборка): {value}\r\nЛокальная выборка может включать сеансы через loopback и неактивные сеансы. Не подтверждает работу с файлами, личность клиента или полноту покрытия."
        )
    }
}

fn snapshot() -> io::Result<Sample> {
    let (mut raw, mut entries, mut total_hint) = (ptr::null_mut(), 0, 0);
    // SAFETY: null server selects local only, no client/user filter, level 0
    // returns client-name entries but we never dereference the buffer. One
    // preferred-size request; writable outputs; no pagination/resume state.
    let status = unsafe {
        NetSessionEnum(
            ptr::null(),
            ptr::null(),
            ptr::null(),
            0,
            &mut raw,
            PREFERRED_BYTES,
            &mut entries,
            &mut total_hint,
            ptr::null_mut(),
        )
    };
    let buffer = Buffer(raw);
    // totalentries is only a hint, never a count of returned records.
    Sample::from_response(status, entries, !buffer.0.is_null())
}

fn overview(sample: &io::Result<Sample>) -> String {
    match sample {
        Ok(Sample::Complete(count)) => crate::trf!(
            "SMB server entries: {count} (may include local and idle sessions; not file activity).",
            "Записи сеансов SMB: {count} (включая возможные локальные и неактивные сеансы; не работа с файлами)."
        ),
        Ok(Sample::Partial(count)) => crate::trf!(
            "SMB server entries: at least {count} (partial; may include local and idle sessions; not file activity).",
            "Записи сеансов SMB: не менее {count} (неполная выборка; возможны локальные и неактивные сеансы; не работа с файлами)."
        ),
        Err(_) => crate::tr!(
            "SMB sample unavailable; coverage unknown.",
            "Выборка SMB недоступна; покрытие неизвестно."
        )
        .into(),
    }
}

pub(crate) fn sample_display() -> crate::localization::Localized {
    let sample = snapshot();
    crate::localization::Localized::render(|| match &sample {
        Ok(value) => value.display(),
        Err(error) => crate::trf!(
            "SMB server session entries (sampled state): unavailable ({error}). Coverage unknown.",
            "Сеансы SMB-сервера: данные недоступны ({error}). Покрытие неизвестно."
        ),
    })
    .with_overview(|| overview(&sample))
}

#[cfg(test)]
pub(crate) fn visual_fixture() -> crate::localization::Localized {
    crate::localization::Localized::render(|| overview(&Ok(Sample::Partial(2))))
}

pub(crate) fn run() -> io::Result<()> {
    let sample = snapshot()?;
    println!("{}", sample.display());
    if matches!(sample, Sample::Partial(_)) {
        return Err(io::Error::other(crate::tr!(
            "SMB server session sample incomplete",
            "Выборка сеансов SMB-сервера неполная"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_smb_evidence_distinguishes_zero_partial_and_failure() {
        let zero = crate::localization::Localized::render(|| overview(&Ok(Sample::Complete(0))));
        let partial = crate::localization::Localized::render(|| overview(&Ok(Sample::Partial(0))));
        let failed = crate::localization::Localized::render(|| {
            overview(&Err(io::Error::from_raw_os_error(5)))
        });
        assert!(zero.contains("entries: 0"));
        assert!(zero.contains("not file activity"));
        assert!(partial.contains("at least 0 (partial"));
        assert!(partial.contains("local and idle sessions"));
        assert!(failed.contains("unavailable; coverage unknown"));
        crate::localization::initialize(Some(crate::localization::Language::Russian));
        assert!(zero.contains("SMB: 0"));
        assert!(partial.contains("не менее 0 (неполная выборка"));
        assert!(failed.contains("Выборка SMB недоступна"));
        crate::localization::initialize(Some(crate::localization::Language::English));
    }

    #[test]
    fn exact_zero_partial_and_unavailable_remain_distinct() {
        assert_eq!(
            Sample::from_response(0, 0, false).unwrap(),
            Sample::Complete(0)
        );
        assert_eq!(
            Sample::from_response(0, 2, true).unwrap(),
            Sample::Complete(2)
        );
        assert_eq!(
            Sample::from_response(ERROR_MORE_DATA, 0, false).unwrap(),
            Sample::Partial(0)
        );
        assert_eq!(
            Sample::from_response(ERROR_MORE_DATA, 3, true).unwrap(),
            Sample::Partial(3)
        );
        assert!(Sample::from_response(0, 1, false).is_err());
        assert_eq!(
            Sample::from_response(5, 0, false)
                .unwrap_err()
                .raw_os_error(),
            Some(5)
        );
        assert!(Sample::Complete(0).display().contains("state): 0"));
        assert!(Sample::Partial(0).display().contains("partial"));
    }
}
