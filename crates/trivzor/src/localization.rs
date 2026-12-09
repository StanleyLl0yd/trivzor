//! Process-wide presentation language, selected once before workers start.
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Language {
    English,
    Russian,
}

impl Language {
    pub(crate) fn from_langid(id: u16) -> Self {
        // LANGID primary language is the low ten bits; Russian is 0x19.
        if id & 0x03ff == 0x19 {
            Self::Russian
        } else {
            Self::English
        }
    }

    pub(crate) fn text(self, english: &'static str, russian: &'static str) -> &'static str {
        match self {
            Self::English => english,
            Self::Russian => russian,
        }
    }
}

static LANGUAGE: OnceLock<Language> = OnceLock::new();

#[cfg(all(windows, not(test)))]
fn system_language() -> Language {
    // SAFETY: documented read-only UI-language query, no arguments.
    Language::from_langid(unsafe {
        windows_sys::Win32::Globalization::GetUserDefaultUILanguage()
    })
}

#[cfg(any(not(windows), test))]
fn system_language() -> Language {
    Language::from_langid(0x0409)
}

pub(crate) fn initialize(explicit: Option<Language>) {
    LANGUAGE.get_or_init(|| explicit.unwrap_or_else(system_language));
}

pub(crate) fn current() -> Language {
    *LANGUAGE.get_or_init(system_language)
}

#[macro_export]
macro_rules! tr {
    ($english:literal, $russian:literal) => {
        $crate::localization::current().text($english, $russian)
    };
}

#[macro_export]
macro_rules! trf {
    ($english:literal, $russian:literal $(, $($args:tt)*)?) => {
        match $crate::localization::current() {
            $crate::localization::Language::English => format!($english $(, $($args)*)?),
            $crate::localization::Language::Russian => format!($russian $(, $($args)*)?),
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primary_ui_language_and_fallback() {
        for id in [0x0019, 0x0419, 0x0819] {
            assert_eq!(Language::from_langid(id), Language::Russian);
        }
        for id in [0, 0x0409, 0x0407, 0x0c00] {
            assert_eq!(Language::from_langid(id), Language::English);
        }
        assert_eq!(
            Language::Russian.text("Coverage unknown", "Покрытие неизвестно"),
            "Покрытие неизвестно"
        );
    }
}
