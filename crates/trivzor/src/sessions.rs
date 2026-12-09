//! Read-only, point-in-time local WTS session metadata. No user/client names,
//! addresses, session content or remote connections.
use std::{io, ptr, slice};
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_INFO_CLASS, WTS_SESSION_INFOW, WTSActive, WTSClientProtocolType,
    WTSConnectQuery, WTSConnectState, WTSConnected, WTSDisconnected, WTSDown,
    WTSEnumerateSessionsW, WTSFreeMemory, WTSIdle, WTSInit, WTSListen, WTSQuerySessionInformationW,
    WTSReset, WTSShadow,
};

const ACTIVE: i32 = WTSActive;
const DISCONNECTED: i32 = WTSDisconnected;
const CONNECTED: i32 = WTSConnected;
const CONNECT_QUERY: i32 = WTSConnectQuery;
const SHADOW: i32 = WTSShadow;
const IDLE: i32 = WTSIdle;
const LISTEN: i32 = WTSListen;
const RESET: i32 = WTSReset;
const DOWN: i32 = WTSDown;
const INIT: i32 = WTSInit;

const LIMIT: usize = 64;

struct Buffer(*mut core::ffi::c_void);

impl Drop for Buffer {
    fn drop(&mut self) {
        // SAFETY: owns a non-null allocation returned by a successful WTS call.
        unsafe { WTSFreeMemory(self.0) };
    }
}

fn query<const N: usize>(id: u32, kind: WTS_INFO_CLASS) -> io::Result<[u8; N]> {
    let (mut raw, mut bytes) = (ptr::null_mut(), 0);
    // SAFETY: local server only; writable outputs; no session mutation.
    let ok = unsafe {
        WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, id, kind, &mut raw, &mut bytes)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if raw.is_null() {
        return Err(io::Error::other("missing WTS query buffer"));
    }
    let buffer = Buffer(raw.cast());
    if bytes as usize != N {
        return Err(io::Error::other("unexpected WTS scalar size"));
    }
    let mut value = [0; N];
    // SAFETY: successful WTS call supplies the exact checked byte count;
    // copy only the requested scalar into owned storage before freeing.
    unsafe { ptr::copy_nonoverlapping(buffer.0.cast::<u8>(), value.as_mut_ptr(), N) };
    Ok(value)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Category {
    ActiveRdp,
    ActiveConsole,
    DisconnectedRdp,
    Other,
    Unknown,
}

fn classify(state: i32, protocol: u16) -> Category {
    match (state, protocol) {
        (ACTIVE, 2) => Category::ActiveRdp,
        (ACTIVE, 0) => Category::ActiveConsole,
        (DISCONNECTED, 2) => Category::DisconnectedRdp,
        (DISCONNECTED, 0) => Category::Other,
        _ => Category::Unknown,
    }
}

fn category(id: u32, state: i32) -> Category {
    // Session 0 is non-interactive; other states (including listeners) do not
    // establish a currently connected interactive client.
    if id == 0 {
        return Category::Other;
    }
    match state {
        ACTIVE | DISCONNECTED => {}
        CONNECTED | CONNECT_QUERY | SHADOW | IDLE | LISTEN | RESET | DOWN | INIT => {
            return Category::Other;
        }
        _ => return Category::Unknown,
    }
    let Ok(before) = query::<4>(id, WTSConnectState) else {
        return Category::Unknown;
    };
    if i32::from_ne_bytes(before) != state {
        return Category::Unknown;
    }
    let Ok(protocol) = query::<2>(id, WTSClientProtocolType) else {
        return Category::Unknown;
    };
    let Ok(after) = query::<4>(id, WTSConnectState) else {
        return Category::Unknown;
    };
    if before != after {
        return Category::Unknown;
    }
    // A stable sampled state is not an atomic snapshot or durable identity.
    classify(state, u16::from_ne_bytes(protocol))
}

#[derive(Default)]
struct Snapshot {
    examined: usize,
    active_rdp: usize,
    active_console: usize,
    disconnected_rdp: usize,
    other: usize,
    unknown: usize,
}

impl Snapshot {
    fn observe(&mut self, category: Category) {
        self.examined += 1;
        match category {
            Category::ActiveRdp => self.active_rdp += 1,
            Category::ActiveConsole => self.active_console += 1,
            Category::DisconnectedRdp => self.disconnected_rdp += 1,
            Category::Other => self.other += 1,
            Category::Unknown => self.unknown += 1,
        }
    }

    fn counts(&self) -> String {
        format!(
            "examined={} active_rdp={} active_console={} disconnected_rdp={} other={} unknown={} limit={LIMIT}",
            self.examined,
            self.active_rdp,
            self.active_console,
            self.disconnected_rdp,
            self.other,
            self.unknown
        )
    }

    fn display(&self) -> String {
        crate::trf!(
            "RDP sessions (sampled state): active RDP={} | disconnected RDP protocol={} | active console={} | other={} | unknown={}\r\nVisible sessions only; last sample, not continuous or complete coverage.",
            "RDP-сеансы (последняя выборка): активные RDP={} | отключённые RDP={} | активная консоль={} | другие={} | неизвестные={}\r\nТолько видимые сеансы; выборка не является непрерывным или полным покрытием.",
            self.active_rdp,
            self.disconnected_rdp,
            self.active_console,
            self.other,
            self.unknown
        )
    }
}

fn snapshot() -> io::Result<Snapshot> {
    let (mut raw, mut count) = (ptr::null_mut(), 0);
    // SAFETY: local server, reserved=0 and version=1; writable outputs.
    let ok =
        unsafe { WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut raw, &mut count) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if raw.is_null() {
        return Err(io::Error::other("missing WTS enumeration buffer"));
    }
    let buffer = Buffer(raw.cast());
    let count = count as usize;
    if count == 0 || count > LIMIT {
        return Err(io::Error::other("empty or oversized WTS enumeration"));
    }
    // SAFETY: successful API returns count initialized WTS_SESSION_INFOW
    // structures, owned by buffer. Bound count before constructing slice.
    // The WinStationName pointer is never dereferenced or retained.
    let entries = unsafe { slice::from_raw_parts(buffer.0.cast::<WTS_SESSION_INFOW>(), count) };
    let mut seen = [0u32; LIMIT];
    let mut result = Snapshot::default();
    for (index, entry) in entries.iter().enumerate() {
        let id = entry.SessionId;
        if id == u32::MAX || seen[..index].contains(&id) {
            return Err(io::Error::other(
                "invalid or duplicate WTS session identity",
            ));
        }
        seen[index] = id;
        result.observe(category(id, entry.State));
    }
    Ok(result)
}

pub(crate) fn sample_display() -> crate::localization::Localized {
    let sample = snapshot();
    crate::localization::Localized::render(|| match &sample {
        Ok(value) => value.display(),
        Err(error) => {
            crate::trf!(
                "RDP sessions (sampled state): unavailable ({error}). Coverage unknown.",
                "RDP-сеансы: данные недоступны ({error}). Покрытие неизвестно."
            )
        }
    })
}

pub(crate) fn run() -> io::Result<()> {
    println!(
        "{}",
        crate::tr!(
            "M0 local WTS session snapshot; not continuous monitoring or remote-host attribution.",
            "M0: локальная выборка сеансов WTS; не непрерывный мониторинг и не определение удалённого узла."
        )
    );
    let result = snapshot()?;
    if crate::localization::current() == crate::localization::Language::Russian {
        println!("{}", result.display());
        println!("Проверено: {} | Лимит: {LIMIT}", result.examined);
    } else {
        println!("{}", result.counts());
    }
    println!(
        "{}",
        crate::tr!(
            "Only visible sessions and sampled protocol/state; coverage unknown. No user or client identity retained.",
            "Только видимые сеансы, протокол и состояние на момент выборки; покрытие неизвестно. Данные пользователя и клиента не сохраняются."
        )
    );
    if result.unknown != 0 {
        return Err(io::Error::other(crate::tr!(
            "one or more session classifications unknown",
            "Не удалось классифицировать один или несколько сеансов"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_active_rdp_is_counted_as_active_remote_protocol() {
        assert_eq!(classify(ACTIVE, 2), Category::ActiveRdp);
        assert_eq!(classify(ACTIVE, 0), Category::ActiveConsole);
        assert_eq!(classify(DISCONNECTED, 2), Category::DisconnectedRdp);
        assert_eq!(classify(DISCONNECTED, 0), Category::Other);
        for state in [ACTIVE, DISCONNECTED] {
            for protocol in [1, 3, u16::MAX] {
                assert_eq!(classify(state, protocol), Category::Unknown);
            }
        }
        assert_eq!(classify(CONNECTED, 2), Category::Unknown);
        assert_eq!(classify(LISTEN, 2), Category::Unknown);
        assert_eq!(category(0, ACTIVE), Category::Other);
        assert_eq!(category(1, LISTEN), Category::Other);
        assert_eq!(category(1, i32::MAX), Category::Unknown);
    }

    #[test]
    #[ignore = "read-only sample on disposable hosted Windows CI only"]
    fn native_session_snapshot() {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        assert_eq!(std::env::var("TRIVZOR_CI_WTS_SAMPLE").as_deref(), Ok("1"));
        let result = snapshot().expect("native local WTS enumeration");
        assert!((1..=LIMIT).contains(&result.examined));
        assert_eq!(
            result.examined,
            result.active_rdp
                + result.active_console
                + result.disconnected_rdp
                + result.other
                + result.unknown
        );
        println!("{}", result.counts());
        crate::ui::assert_session_snapshot();
        println!(
            "Native WTS sample and startup UI; positive RDP and complete visibility not established."
        );
    }
}
