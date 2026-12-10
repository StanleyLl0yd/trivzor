//! Thread-local presentation language; monitoring evidence is language independent.
use std::cell::Cell;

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

thread_local! {
    static LANGUAGE: Cell<Language> = Cell::new(system_language());
    #[cfg(windows)]
    static CHOICE: Cell<Option<Language>> = const { Cell::new(None) };
}

#[cfg(all(windows, not(test)))]
pub(crate) fn system_language() -> Language {
    // SAFETY: documented read-only UI-language query, no arguments.
    Language::from_langid(unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() })
}

#[cfg(any(not(windows), test))]
pub(crate) fn system_language() -> Language {
    Language::from_langid(0x0409)
}

pub(crate) fn initialize(explicit: Option<Language>) {
    LANGUAGE.set(explicit.unwrap_or_else(system_language));
    #[cfg(windows)]
    CHOICE.set(explicit);
}

#[cfg(windows)]
pub(crate) fn selected() -> Option<Language> {
    CHOICE.get()
}

pub(crate) fn current() -> Language {
    LANGUAGE.get()
}

// Only presentation closures may use this helper: never perform a native
// query twice. Restore the calling thread's language even during unwind.
#[cfg(windows)]
fn with_language<T>(language: Language, render: impl FnOnce() -> T) -> T {
    struct Restore(Language);
    impl Drop for Restore {
        fn drop(&mut self) {
            LANGUAGE.set(self.0);
        }
    }
    let _restore = Restore(LANGUAGE.replace(language));
    render()
}

#[cfg(windows)]
#[derive(Debug, Default)]
pub(crate) struct Localized {
    english: String,
    russian: String,
    overview: Option<(String, String)>,
}

#[cfg(windows)]
impl Localized {
    pub(crate) fn render(render: impl Fn() -> String) -> Self {
        Self {
            english: with_language(Language::English, &render),
            russian: with_language(Language::Russian, render),
            overview: None,
        }
    }

    pub(crate) fn with_overview(mut self, render: impl Fn() -> String) -> Self {
        self.overview = Some((
            with_language(Language::English, &render),
            with_language(Language::Russian, render),
        ));
        self
    }

    pub(crate) fn overview(&self) -> &str {
        match (&self.overview, current()) {
            (Some((english, _)), Language::English) => english,
            (Some((_, russian)), Language::Russian) => russian,
            (None, _) => self.text(),
        }
    }

    pub(crate) fn text(&self) -> &str {
        match current() {
            Language::English => &self.english,
            Language::Russian => &self.russian,
        }
    }
}

#[cfg(windows)]
impl std::fmt::Display for Localized {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.text())
    }
}

#[cfg(windows)]
impl std::ops::Deref for Localized {
    type Target = str;

    fn deref(&self) -> &str {
        self.text()
    }
}

#[cfg(all(windows, test))]
impl From<&str> for Localized {
    fn from(value: &str) -> Self {
        Self {
            english: value.into(),
            russian: value.into(),
            overview: None,
        }
    }
}

#[cfg(windows)]
#[macro_export]
macro_rules! localized {
    ($english:literal, $russian:literal $(, $($args:tt)*)?) => {
        $crate::localization::Localized::render(|| {
            $crate::trf!($english, $russian $(, $($args)*)?)
        })
    };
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
