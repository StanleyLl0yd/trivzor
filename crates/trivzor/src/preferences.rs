//! Explicit per-user appearance settings; no sensor or security configuration.
use std::{io, ptr};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_DWORD, REG_OPTION_NON_VOLATILE, RRF_RT_REG_DWORD,
    RegCloseKey, RegCreateKeyExW, RegGetValueW, RegSetValueExW,
};

const PATH: &str = r"Software\Trivzor\Appearance";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum Choice {
    #[default]
    System = 0,
    First = 1,
    Second = 2,
}

impl Choice {
    fn decode(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::System),
            1 => Some(Self::First),
            2 => Some(Self::Second),
            _ => None,
        }
    }

    pub(crate) fn next(self) -> Self {
        match self {
            Self::System => Self::First,
            Self::First => Self::Second,
            Self::Second => Self::System,
        }
    }

    pub(crate) fn from_language(language: Option<crate::localization::Language>) -> Self {
        use crate::localization::Language;
        match language {
            None => Self::System,
            Some(Language::English) => Self::First,
            Some(Language::Russian) => Self::Second,
        }
    }

    pub(crate) fn language(self) -> Option<crate::localization::Language> {
        use crate::localization::Language;
        match self {
            Self::System => None,
            Self::First => Some(Language::English),
            Self::Second => Some(Language::Russian),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Setting {
    Language,
    Theme,
}

impl Setting {
    fn name(self) -> &'static str {
        match self {
            Self::Language => "Language",
            Self::Theme => "Theme",
        }
    }
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: owned key, never a predefined root.
        unsafe { RegCloseKey(self.0) };
    }
}

fn read_at(path: &str, setting: Setting) -> io::Result<Choice> {
    let path = crate::snapshot::wide(path);
    let name = crate::snapshot::wide(setting.name());
    let mut value = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: fixed NUL-terminated names and bounded DWORD output.
    let result = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            path.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            (&mut value as *mut u32).cast(),
            &mut size,
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        return Ok(Choice::System);
    }
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    if size != std::mem::size_of::<u32>() as u32 {
        return Err(io::Error::other("invalid presentation preference size"));
    }
    Choice::decode(value).ok_or_else(|| io::Error::other("invalid presentation preference"))
}

fn open_at(path: &str) -> io::Result<(Key, u32)> {
    let path = crate::snapshot::wide(path);
    let mut key = ptr::null_mut();
    let mut disposition = 0;
    // SAFETY: fixed app-owned production path or unique owned test path.
    // Request value-write access only; no ACL, policy or autorun change.
    let result = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            path.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            ptr::null(),
            &mut key,
            &mut disposition,
        )
    };
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    if key.is_null() {
        return Err(io::Error::other("presentation preference key unavailable"));
    }
    Ok((Key(key), disposition))
}

fn save_at(path: &str, setting: Setting, choice: Choice) -> io::Result<()> {
    let (key, _) = open_at(path)?;
    let name = crate::snapshot::wide(setting.name());
    let bytes = (choice as u32).to_le_bytes();
    // SAFETY: owned key and exact four initialized bytes for REG_DWORD.
    let result = unsafe {
        RegSetValueExW(
            key.0,
            name.as_ptr(),
            0,
            REG_DWORD,
            bytes.as_ptr(),
            bytes.len() as u32,
        )
    };
    if result == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(result as i32))
    }
}

pub(crate) fn read(setting: Setting) -> io::Result<Choice> {
    read_at(PATH, setting)
}

pub(crate) fn save(setting: Setting, choice: Choice) -> io::Result<()> {
    save_at(PATH, setting, choice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Registry::{REG_CREATED_NEW_KEY, RegDeleteKeyW};

    #[test]
    fn presentation_choice_is_closed_and_round_trips() {
        assert_eq!(Choice::decode(0), Some(Choice::System));
        assert_eq!(Choice::decode(1), Some(Choice::First));
        assert_eq!(Choice::decode(2), Some(Choice::Second));
        assert_eq!(Choice::decode(u32::MAX), None);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = format!(
            r"Software\TrivzorAppearanceFixture-{}-{nonce}",
            std::process::id()
        );
        let (key, disposition) = open_at(&path).unwrap();
        assert_eq!(
            disposition, REG_CREATED_NEW_KEY,
            "never touch a preexisting fixture key"
        );
        drop(key);
        struct Cleanup(Vec<u16>);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                // SAFETY: exact unique test-only key created above.
                if !self.0.is_empty() {
                    unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, self.0.as_ptr()) };
                }
            }
        }
        let mut cleanup = Cleanup(crate::snapshot::wide(&path));
        assert_eq!(read_at(&path, Setting::Language).unwrap(), Choice::System);
        for choice in [Choice::First, Choice::Second, Choice::System] {
            save_at(&path, Setting::Language, choice).unwrap();
            assert_eq!(read_at(&path, Setting::Language).unwrap(), choice);
        }
        save_at(&path, Setting::Theme, Choice::Second).unwrap();
        assert_eq!(read_at(&path, Setting::Theme).unwrap(), Choice::Second);
        assert_eq!(read_at(&path, Setting::Language).unwrap(), Choice::System);
        // SAFETY: exact owned key; all handles closed.
        let result = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, cleanup.0.as_ptr()) };
        assert_eq!(result, ERROR_SUCCESS);
        cleanup.0.clear();
    }
}
