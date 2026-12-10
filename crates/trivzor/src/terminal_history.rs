//! Bounded startup samples of fixed operational records, not remote-origin detectors.
use crate::snapshot::{Handle, wide};
use std::io;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::ERROR_NO_MORE_ITEMS;
use windows_sys::Win32::System::EventLog::{
    EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
};

const LIMIT: usize = 8;
const LSM: &str = "Microsoft-Windows-TerminalServices-LocalSessionManager";
const RCM: &str = "Microsoft-Windows-TerminalServices-RemoteConnectionManager";
const LSM_GUID: &str = "5d896912-022d-40aa-a3a8-4fa5515c76d7";
const RCM_GUID: &str = "c76baa63-ae81-421c-b425-340b4b24157f";

#[derive(Clone, Copy)]
pub(crate) struct Kind {
    provider: &'static str,
    guid: &'static str,
    pub(crate) id: u32,
    en: &'static str,
    ru: &'static str,
}

pub(crate) const KINDS: [Kind; 5] = [
    Kind {
        provider: RCM,
        guid: RCM_GUID,
        id: 1149,
        en: "RCM authentication record",
        ru: "Запись аутентификации RCM",
    },
    Kind {
        provider: LSM,
        guid: LSM_GUID,
        id: 21,
        en: "LSM session logon record",
        ru: "Запись входа в сеанс LSM",
    },
    Kind {
        provider: LSM,
        guid: LSM_GUID,
        id: 23,
        en: "LSM session logoff record",
        ru: "Запись выхода из сеанса LSM",
    },
    Kind {
        provider: LSM,
        guid: LSM_GUID,
        id: 24,
        en: "LSM session disconnect record",
        ru: "Запись отключения сеанса LSM",
    },
    Kind {
        provider: LSM,
        guid: LSM_GUID,
        id: 25,
        en: "LSM session reconnect record",
        ru: "Запись повторного подключения LSM",
    },
];

pub(crate) const ADMIN_KINDS: [Kind; 3] = [
    Kind {
        provider: "Microsoft-Windows-WinRM",
        guid: "a7975c8f-ac13-49f1-87da-5a984a4ab417",
        id: 6,
        en: "WinRM client session creation record",
        ru: "Запись создания клиентского сеанса WinRM",
    },
    Kind {
        provider: "Microsoft-Windows-WinRM",
        guid: "a7975c8f-ac13-49f1-87da-5a984a4ab417",
        id: 91,
        en: "WinRM server shell creation record",
        ru: "Запись создания серверной оболочки WinRM",
    },
    Kind {
        provider: "Microsoft-Windows-WMI-Activity",
        guid: "1418ef04-b0b4-4623-bf7e-d74ab47bbdaa",
        id: 5858,
        en: "WMI operation error record",
        ru: "Запись ошибки операции WMI",
    },
];

pub(crate) const ALL_KINDS: [Kind; KINDS.len() + ADMIN_KINDS.len()] = [
    KINDS[0],
    KINDS[1],
    KINDS[2],
    KINDS[3],
    KINDS[4],
    ADMIN_KINDS[0],
    ADMIN_KINDS[1],
    ADMIN_KINDS[2],
];

impl Kind {
    pub(crate) fn label(self) -> &'static str {
        crate::localization::current().text(self.en, self.ru)
    }

    pub(crate) fn channel(self) -> String {
        format!("{}/Operational", self.provider)
    }

    pub(crate) fn filter(self) -> String {
        // Only fixed manifest identities and v0. Unsupported versions are
        // outside this sample, not proof of no matching activity.
        format!(
            "*[System[Provider[@Name='{}' and (@Guid='{{{}}}' or @Guid='{{{}}}')] and EventID={} and Version=0]]",
            self.provider,
            self.guid,
            self.guid.to_ascii_uppercase(),
            self.id
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Count {
    Exhausted(usize),
    Bounded,
    Unavailable(Option<i32>),
    TimedOut,
}

pub(crate) fn sample_kind(kind: Kind, deadline: Instant) -> Count {
    if Instant::now() >= deadline {
        return Count::TimedOut;
    }
    let channel = wide(&kind.channel());
    let filter = wide(&kind.filter());
    // SAFETY: local read-only query; fixed channel/filter, live UTF-16 buffers.
    let raw = unsafe {
        EvtQuery(
            0,
            channel.as_ptr(),
            filter.as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        )
    };
    if raw == 0 {
        return Count::Unavailable(io::Error::last_os_error().raw_os_error());
    }
    let query = Handle(raw);
    for count in 0..LIMIT {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Count::TimedOut;
        }
        let (mut raw_event, mut returned) = (0, 0);
        let timeout = remaining.as_millis().clamp(1, 1000) as u32;
        // SAFETY: live query, one initialized writable event slot and count.
        let ok = unsafe { EvtNext(query.0, 1, &mut raw_event, timeout, 0, &mut returned) };
        if ok == 0 {
            let error = io::Error::last_os_error().raw_os_error();
            return if error == Some(ERROR_NO_MORE_ITEMS as i32) {
                Count::Exhausted(count)
            } else {
                Count::Unavailable(error)
            };
        }
        if raw_event == 0 {
            return Count::Unavailable(None);
        }
        // Never render the record, its header or payload. Close immediately.
        let _event = Handle(raw_event);
        if returned != 1 {
            return Count::Unavailable(None);
        }
    }
    Count::Bounded
}

fn sample() -> [Count; 5] {
    let deadline = Instant::now() + Duration::from_secs(8);
    KINDS.map(|kind| sample_kind(kind, deadline))
}

fn line(kind: Kind, count: Count) -> String {
    let label = kind.label();
    let value = match count {
        Count::Exhausted(n) => n.to_string(),
        Count::Bounded => format!("{LIMIT}+"),
        Count::Unavailable(Some(code)) => {
            crate::trf!("unavailable (Win32 {code})", "недоступно (Win32 {code})")
        }
        Count::Unavailable(None) => crate::tr!(
            "unknown (invalid response)",
            "неизвестно (некорректный ответ)"
        )
        .into(),
        Count::TimedOut => crate::tr!(
            "unknown (sample deadline)",
            "неизвестно (лимит времени выборки)"
        )
        .into(),
    };
    format!("{label} ({}): {value}", kind.id)
}

fn display(counts: &[Count; 5]) -> String {
    let rows = KINDS
        .into_iter()
        .zip(counts.iter().copied())
        .map(|(kind, count)| line(kind, count))
        .collect::<Vec<_>>()
        .join("\r\n");
    crate::trf!(
        "Terminal Services records (startup sample, v0 only, up to 8 per kind; no time window)\r\n{rows}\r\nThese are matching records, not unique sessions, remote origin, successful desktop access or verified coverage. Zero does not establish absence of activity.",
        "Записи Terminal Services (выборка при запуске, только v0, до 8 на вид; без временного окна)\r\n{rows}\r\nЭто подходящие записи, а не уникальные сеансы, удалённый источник, успешный доступ к рабочему столу или подтверждённое покрытие. Ноль не доказывает отсутствие активности."
    )
}

fn admin_display(counts: &[Count; 3]) -> String {
    let rows = ADMIN_KINDS
        .into_iter()
        .zip(counts.iter().copied())
        .map(|(kind, count)| line(kind, count))
        .collect::<Vec<_>>()
        .join("\r\n");
    crate::trf!(
        "WinRM / WMI records (startup sample, v0 only, up to 8 per kind; no time window)\r\n{rows}\r\nCreation and error records are not proof of remote origin, command execution, malicious activity or complete coverage.",
        "Записи WinRM / WMI (выборка при запуске, только v0, до 8 на вид; без временного окна)\r\n{rows}\r\nЗаписи создания и ошибок не доказывают удалённый источник, выполнение команд, вредоносную активность или полноту покрытия."
    )
}

pub(crate) fn startup_display() -> crate::localization::Localized {
    let deadline = Instant::now() + Duration::from_secs(8);
    let counts = KINDS.map(|kind| sample_kind(kind, deadline));
    let admin = ADMIN_KINDS.map(|kind| sample_kind(kind, deadline));
    crate::localization::Localized::render(|| {
        format!("{}\r\n\r\n{}", display(&counts), admin_display(&admin))
    })
}

pub(crate) fn run_admin() -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(8);
    let counts = ADMIN_KINDS.map(|kind| sample_kind(kind, deadline));
    println!("{}", admin_display(&counts));
    if counts
        .iter()
        .any(|count| matches!(count, Count::Unavailable(_) | Count::TimedOut))
    {
        return Err(io::Error::other(crate::tr!(
            "WinRM / WMI sample incomplete",
            "Выборка WinRM / WMI неполная"
        )));
    }
    Ok(())
}

pub(crate) fn run() -> io::Result<()> {
    let counts = sample();
    println!("{}", display(&counts));
    if counts
        .iter()
        .any(|count| matches!(count, Count::Unavailable(_) | Count::TimedOut))
    {
        return Err(io::Error::other(crate::tr!(
            "Terminal Services sample incomplete",
            "Выборка Terminal Services неполная"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_fixed_channel_provider_id_and_version_filters() {
        for kind in ALL_KINDS {
            let filter = kind.filter();
            assert!(filter.contains(&format!("@Name='{}'", kind.provider)));
            assert!(filter.contains(&format!("@Guid='{{{}}}'", kind.guid)));
            assert!(filter.contains(&format!("EventID={} and Version=0", kind.id)));
            assert!(kind.channel().ends_with("/Operational"));
            assert!(!filter.contains("EventData"));
            assert!(!filter.contains("UserData"));
        }
    }

    #[test]
    fn zero_bound_and_unknown_are_distinct() {
        let kind = KINDS[0];
        assert!(line(kind, Count::Exhausted(0)).ends_with(": 0"));
        assert!(line(kind, Count::Bounded).ends_with(": 8+"));
        assert!(line(kind, Count::Unavailable(Some(5))).contains("Win32 5"));
        assert_ne!(line(kind, Count::TimedOut), line(kind, Count::Exhausted(0)));
        assert_eq!(sample_kind(kind, Instant::now()), Count::TimedOut);
    }
}
