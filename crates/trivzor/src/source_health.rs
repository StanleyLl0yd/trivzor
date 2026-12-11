//! Read-only startup evidence about fixed local event and administration sources.
use std::{io, mem::size_of, ptr};
use windows_sys::Win32::System::EventLog::{
    EVT_VARIANT, EvtChannelConfigEnabled, EvtGetChannelConfigProperty, EvtOpenChannelConfig,
    EvtVarTypeBoolean,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_HANDLE,
    SC_MANAGER_CONNECT, SERVICE_CONTINUE_PENDING, SERVICE_PAUSE_PENDING, SERVICE_PAUSED,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STOP_PENDING, SERVICE_STOPPED,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ServiceState {
    Running,
    Stopped,
    Starting,
    Stopping,
    Paused,
    Pausing,
    Continuing,
    Unknown(u32),
}

impl ServiceState {
    fn from_raw(value: u32) -> Self {
        match value {
            SERVICE_RUNNING => Self::Running,
            SERVICE_STOPPED => Self::Stopped,
            SERVICE_START_PENDING => Self::Starting,
            SERVICE_STOP_PENDING => Self::Stopping,
            SERVICE_PAUSED => Self::Paused,
            SERVICE_PAUSE_PENDING => Self::Pausing,
            SERVICE_CONTINUE_PENDING => Self::Continuing,
            other => Self::Unknown(other),
        }
    }

    fn label(self) -> String {
        match self {
            Self::Running => crate::tr!("running", "работает").into(),
            Self::Stopped => crate::tr!("stopped", "остановлена").into(),
            Self::Starting => crate::tr!("start pending", "запускается").into(),
            Self::Stopping => crate::tr!("stop pending", "останавливается").into(),
            Self::Paused => crate::tr!("paused", "приостановлена").into(),
            Self::Pausing => crate::tr!("pause pending", "приостанавливается").into(),
            Self::Continuing => crate::tr!("continue pending", "возобновляется").into(),
            Self::Unknown(code) => {
                crate::trf!("unknown state ({code})", "неизвестное состояние ({code})")
            }
        }
    }
}

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns one valid service or SCM handle.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager() -> io::Result<ScHandle> {
    // SAFETY: null machine/database selects the local active SCM. Connect only.
    let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(ScHandle(manager))
}

fn service_state(manager: &ScHandle, name: &str) -> io::Result<ServiceState> {
    let name = crate::snapshot::wide(name);
    // SAFETY: live SCM and NUL-terminated fixed service name; query rights only.
    let service = unsafe { OpenServiceW(manager.0, name.as_ptr(), SERVICE_QUERY_STATUS) };
    if service.is_null() {
        return Err(io::Error::last_os_error());
    }
    let service = ScHandle(service);
    let mut status = SERVICE_STATUS::default();
    // SAFETY: owned query handle and initialized writable fixed-size status.
    if unsafe { QueryServiceStatus(service.0, &mut status) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ServiceState::from_raw(status.dwCurrentState))
}

fn decode_channel(value: &EVT_VARIANT, used: u32) -> io::Result<bool> {
    if used as usize != size_of::<EVT_VARIANT>() || value.Type != EvtVarTypeBoolean as u32 {
        return Err(io::Error::other("unexpected channel property type or size"));
    }
    // SAFETY: validated exact scalar Boolean variant; no pointer is dereferenced.
    Ok(unsafe { value.Anonymous.BooleanVal } != 0)
}

fn channel_enabled(name: &str) -> io::Result<bool> {
    let name = crate::snapshot::wide(name);
    // SAFETY: local event service, fixed NUL-terminated channel name, reserved flags zero.
    let handle = unsafe { EvtOpenChannelConfig(0, name.as_ptr(), 0) };
    if handle == 0 {
        return Err(io::Error::last_os_error());
    }
    let handle = crate::snapshot::Handle(handle);
    let mut value = EVT_VARIANT::default();
    let mut used = 0;
    // SAFETY: fixed scalar property; initialized aligned buffer and writable size.
    let ok = unsafe {
        EvtGetChannelConfigProperty(
            handle.0,
            EvtChannelConfigEnabled,
            0,
            size_of::<EVT_VARIANT>() as u32,
            &mut value,
            &mut used,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    decode_channel(&value, used)
}

fn unavailable(code: Option<i32>) -> String {
    match code {
        Some(code) => crate::trf!("unavailable (Win32 {code})", "недоступно (Win32 {code})"),
        None => crate::tr!(
            "unknown (invalid response)",
            "неизвестно (некорректный ответ)"
        )
        .into(),
    }
}

pub(crate) struct Snapshot {
    service: Result<ServiceState, Option<i32>>,
    channel: Result<bool, Option<i32>>,
}

impl Snapshot {
    pub(crate) fn lines(&self) -> [String; 2] {
        let service = match self.service {
            Ok(state) => state.label(),
            Err(code) => unavailable(code),
        };
        let channel = match self.channel {
            Ok(true) => crate::tr!("enabled", "включён").into(),
            Ok(false) => crate::tr!("disabled", "выключен").into(),
            Err(code) => unavailable(code),
        };
        [
            crate::trf!(
                "Event Log service (sample): {service}",
                "Служба журнала событий (снимок): {service}"
            ),
            crate::trf!(
                "Security channel (sample): {channel}",
                "Канал Security (снимок): {channel}"
            ),
        ]
    }

    pub(crate) fn incomplete(&self) -> bool {
        matches!(self.service, Err(_) | Ok(ServiceState::Unknown(_))) || self.channel.is_err()
    }
}

pub(crate) fn snapshot() -> Snapshot {
    Snapshot {
        service: manager()
            .and_then(|manager| service_state(&manager, "EventLog"))
            .map_err(|error| error.raw_os_error()),
        channel: channel_enabled("Security").map_err(|error| error.raw_os_error()),
    }
}

const ADMIN_SERVICES: [&str; 5] = [
    "TermService",
    "LanmanServer",
    "RemoteRegistry",
    "WinRM",
    "Winmgmt",
];

const ADMIN_CHANNELS: [&str; 4] = [
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-WinRM/Operational",
    "Microsoft-Windows-WMI-Activity/Operational",
];

const SERVICE_NOT_FOUND: i32 = 1060;
const CHANNEL_NOT_FOUND: i32 = 15007;

struct AdminSnapshot {
    services: [Result<ServiceState, Option<i32>>; ADMIN_SERVICES.len()],
    channels: [Result<bool, Option<i32>>; ADMIN_CHANNELS.len()],
}

impl AdminSnapshot {
    fn lines(&self) -> impl Iterator<Item = String> + '_ {
        let services = ADMIN_SERVICES
            .into_iter()
            .zip(self.services)
            .map(|(name, result)| {
                let state = match result {
                    Ok(state) => state.label(),
                    Err(Some(SERVICE_NOT_FOUND)) => {
                        crate::tr!("not installed (Win32 1060)", "не установлена (Win32 1060)")
                            .into()
                    }
                    Err(code) => unavailable(code),
                };
                crate::trf!(
                    "{name} service (sample): {state}",
                    "Служба {name} (снимок): {state}"
                )
            });
        let channels = ADMIN_CHANNELS
            .into_iter()
            .zip(self.channels)
            .map(|(name, result)| {
                let state = match result {
                    Ok(true) => crate::tr!("enabled", "включён").into(),
                    Ok(false) => crate::tr!("disabled", "выключен").into(),
                    Err(Some(CHANNEL_NOT_FOUND)) => {
                        crate::tr!("not found (Win32 15007)", "не найден (Win32 15007)").into()
                    }
                    Err(code) => unavailable(code),
                };
                crate::trf!(
                    "{name} channel (sample): {state}",
                    "Канал {name} (снимок): {state}"
                )
            });
        services.chain(channels)
    }

    fn incomplete(&self) -> bool {
        self.services.iter().any(|result| {
            !matches!(
                result,
                Ok(ServiceState::Running
                    | ServiceState::Stopped
                    | ServiceState::Starting
                    | ServiceState::Stopping
                    | ServiceState::Paused
                    | ServiceState::Pausing
                    | ServiceState::Continuing)
                    | Err(Some(SERVICE_NOT_FOUND))
            )
        }) || self
            .channels
            .iter()
            .any(|result| !matches!(result, Ok(_) | Err(Some(CHANNEL_NOT_FOUND))))
    }

    fn display(&self) -> String {
        let rows = self.lines().collect::<Vec<_>>().join("\r\n");
        crate::trf!(
            "Remote administration prerequisites (startup sample, not continuous)\r\n{rows}\r\nService and channel states do not establish network exposure, remote access, command execution or event delivery. No settings changed.",
            "Предпосылки удалённого администрирования (снимок при запуске, не непрерывная проверка)\r\n{rows}\r\nСостояния служб и каналов не доказывают доступность по сети, удалённый доступ, выполнение команд или доставку событий. Настройки не изменены."
        )
    }
}

fn admin_snapshot() -> AdminSnapshot {
    let services = match manager() {
        Ok(manager) => ADMIN_SERVICES
            .map(|name| service_state(&manager, name).map_err(|error| error.raw_os_error())),
        Err(error) => [Err(error.raw_os_error()); ADMIN_SERVICES.len()],
    };
    let channels =
        ADMIN_CHANNELS.map(|name| channel_enabled(name).map_err(|error| error.raw_os_error()));
    AdminSnapshot { services, channels }
}

pub(crate) fn admin_display() -> crate::localization::Localized {
    let snapshot = admin_snapshot();
    crate::localization::Localized::render(|| snapshot.display())
}

pub(crate) fn run_admin() -> io::Result<()> {
    let snapshot = admin_snapshot();
    println!("{}", snapshot.display());
    if snapshot.incomplete() {
        return Err(io::Error::other(crate::tr!(
            "Remote administration prerequisite sample incomplete",
            "Снимок предпосылок удалённого администрирования неполон"
        )));
    }
    Ok(())
}

const INVENTORY_SERVICES: [&str; 11] = [
    "TermService",
    "LanmanServer",
    "WinRM",
    "RemoteRegistry",
    "Winmgmt",
    "sshd",
    "AnyDesk",
    "RustDesk",
    "TeamViewer",
    "chromoting",
    "tvnserver",
];

pub(crate) struct InventoryServices([Result<ServiceState, Option<i32>>; INVENTORY_SERVICES.len()]);

impl InventoryServices {
    pub(crate) fn overview(&self) -> String {
        let running = INVENTORY_SERVICES
            .into_iter()
            .zip(self.0)
            .filter_map(|(name, result)| {
                matches!(result, Ok(ServiceState::Running)).then_some(name)
            })
            .collect::<Vec<_>>();
        let names = if running.is_empty() {
            crate::tr!("none in sample", "нет в выборке").into()
        } else {
            running.join(", ")
        };
        let limitation = if self.incomplete() {
            crate::tr!("; some states unknown", "; часть состояний неизвестна")
        } else {
            ""
        };
        crate::trf!(
            "Running fixed service names: {names}{limitation}",
            "Работающие службы из списка: {names}{limitation}"
        )
    }

    pub(crate) fn incomplete(&self) -> bool {
        self.0.iter().any(|result| {
            !matches!(result, Ok(state) if !matches!(state, ServiceState::Unknown(_)))
                && !matches!(result, Err(Some(SERVICE_NOT_FOUND)))
        })
    }

    pub(crate) fn display(&self) -> String {
        INVENTORY_SERVICES
            .into_iter()
            .zip(self.0)
            .map(|(name, result)| {
                let state = match result {
                    Ok(state) => state.label(),
                    Err(Some(SERVICE_NOT_FOUND)) => crate::tr!(
                        "service name not found (Win32 1060)",
                        "имя службы не найдено (Win32 1060)"
                    )
                    .into(),
                    Err(code) => unavailable(code),
                };
                crate::trf!(
                    "Inventory {name} service (sample): {state}",
                    "Инвентаризация: служба {name} (снимок): {state}"
                )
            })
            .collect::<Vec<_>>()
            .join("\r\n")
    }
}

pub(crate) fn inventory_services() -> InventoryServices {
    InventoryServices(match manager() {
        Ok(manager) => INVENTORY_SERVICES
            .map(|name| service_state(&manager, name).map_err(|error| error.raw_os_error())),
        Err(error) => [Err(error.raw_os_error()); INVENTORY_SERVICES.len()],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_scm_states_and_unknown() {
        for (raw, expected) in [
            (SERVICE_RUNNING, ServiceState::Running),
            (SERVICE_STOPPED, ServiceState::Stopped),
            (SERVICE_START_PENDING, ServiceState::Starting),
            (SERVICE_STOP_PENDING, ServiceState::Stopping),
            (SERVICE_PAUSED, ServiceState::Paused),
            (SERVICE_PAUSE_PENDING, ServiceState::Pausing),
            (SERVICE_CONTINUE_PENDING, ServiceState::Continuing),
            (0, ServiceState::Unknown(0)),
            (u32::MAX, ServiceState::Unknown(u32::MAX)),
        ] {
            assert_eq!(ServiceState::from_raw(raw), expected);
        }
    }

    #[test]
    fn channel_requires_exact_scalar_type_and_size() {
        let mut value = EVT_VARIANT {
            Type: EvtVarTypeBoolean as u32,
            ..Default::default()
        };
        let size = size_of::<EVT_VARIANT>() as u32;
        value.Anonymous.BooleanVal = 0;
        assert!(!decode_channel(&value, size).unwrap());
        value.Anonymous.BooleanVal = 1;
        assert!(decode_channel(&value, size).unwrap());
        assert!(decode_channel(&value, size - 1).is_err());
        assert!(decode_channel(&value, size + 1).is_err());
        value.Type |= 128;
        assert!(decode_channel(&value, size).is_err());
        value.Type = 0;
        assert!(decode_channel(&value, size).is_err());
    }

    #[test]
    fn admin_state_distinguishes_missing_disabled_and_inaccessible() {
        let mut sample = AdminSnapshot {
            services: [Ok(ServiceState::Stopped); ADMIN_SERVICES.len()],
            channels: [Ok(false); ADMIN_CHANNELS.len()],
        };
        sample.services[2] = Err(Some(SERVICE_NOT_FOUND));
        sample.channels[1] = Err(Some(CHANNEL_NOT_FOUND));
        assert!(!sample.incomplete());
        let lines = sample.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 9);
        assert!(lines[2].contains("RemoteRegistry"));
        assert!(lines[2].contains("Win32 1060"));
        assert!(lines[6].contains("Win32 15007"));
        assert!(lines[5].contains(crate::tr!("disabled", "выключен")));
        sample.services[0] = Ok(ServiceState::Unknown(0));
        assert!(sample.incomplete());
        sample.services[0] = Ok(ServiceState::Running);
        sample.channels[0] = Err(Some(5));
        assert!(sample.incomplete());
        assert!(sample.display().contains("Win32 5"));
        assert!(sample.display().contains(crate::tr!(
            "do not establish network exposure",
            "не доказывают доступность по сети"
        )));
    }

    #[test]
    fn known_negative_is_not_unknown_or_positive_coverage() {
        let known = Snapshot {
            service: Ok(ServiceState::Stopped),
            channel: Ok(false),
        };
        assert!(!known.incomplete());
        assert!(known.lines()[0].contains(crate::tr!("stopped", "остановлена")));
        assert!(known.lines()[1].contains(crate::tr!("disabled", "выключен")));
        let unavailable = Snapshot {
            service: Ok(ServiceState::Unknown(0)),
            channel: Err(Some(5)),
        };
        assert!(unavailable.incomplete());
        assert!(unavailable.lines()[1].contains("Win32 5"));
    }
}
