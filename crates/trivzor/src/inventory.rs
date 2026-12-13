//! Passive local listener and remote-tool name inventory.
use std::fmt::Write as _;
use std::mem::{offset_of, size_of};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::{io, ptr};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_FILES, ERROR_SUCCESS, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP_STATE_LISTEN, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};

const PORTS: [(&str, u16); 5] = [
    ("SSH", 22),
    ("SMB", 445),
    ("RDP", 3389),
    ("WinRM HTTP", 5985),
    ("WinRM HTTPS", 5986),
];
const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROCESSES: usize = 4096;
const MAX_OWNERS: usize = 8;
const TOOLS: [(&str, &[&str]); 7] = [
    ("AnyDesk", &["anydesk.exe"]),
    ("RustDesk", &["rustdesk.exe"]),
    (
        "TeamViewer",
        &[
            "teamviewer.exe",
            "teamviewer_service.exe",
            "teamviewer_desktop.exe",
        ],
    ),
    (
        "Chrome Remote Desktop",
        &["remoting_host.exe", "remoting_desktop.exe"],
    ),
    ("Quick Assist", &["quickassist.exe"]),
    (
        "VNC",
        &[
            "winvnc.exe",
            "tvnserver.exe",
            "vncserver.exe",
            "vncserverui.exe",
        ],
    ),
    ("OpenSSH server", &["sshd.exe"]),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scope {
    Loopback,
    Wildcard,
    Other,
}

fn scope_v4(address: [u8; 4]) -> Scope {
    let address = Ipv4Addr::from(address);
    if address.is_loopback() {
        Scope::Loopback
    } else if address.is_unspecified() {
        Scope::Wildcard
    } else {
        Scope::Other
    }
}

fn scope_v6(address: [u8; 16]) -> Scope {
    let address = Ipv6Addr::from(address);
    if let Some(mapped) = address.to_ipv4_mapped() {
        return scope_v4(mapped.octets());
    }
    if address.is_loopback() {
        Scope::Loopback
    } else if address.is_unspecified() {
        Scope::Wildcard
    } else {
        Scope::Other
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Listener {
    port: u16,
    scope: Scope,
    pid: u32,
}

fn decode_port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

fn v4(row: MIB_TCPROW_OWNER_PID) -> io::Result<Listener> {
    if row.dwState != MIB_TCP_STATE_LISTEN as u32 {
        return Err(io::Error::other("unexpected TCP listener state"));
    }
    Ok(Listener {
        port: decode_port(row.dwLocalPort),
        scope: scope_v4(row.dwLocalAddr.to_ne_bytes()),
        pid: row.dwOwningPid,
    })
}

fn v6(row: MIB_TCP6ROW_OWNER_PID) -> io::Result<Listener> {
    if row.dwState != MIB_TCP_STATE_LISTEN as u32 {
        return Err(io::Error::other("unexpected TCP listener state"));
    }
    Ok(Listener {
        port: decode_port(row.dwLocalPort),
        scope: scope_v6(row.ucLocalAddr),
        pid: row.dwOwningPid,
    })
}

fn table(family: u32, ports: &[u16]) -> io::Result<Vec<Listener>> {
    let mut bytes = 0u32;
    // SAFETY: null sizing request; local listener table only.
    let result = unsafe {
        GetExtendedTcpTable(
            ptr::null_mut(),
            &mut bytes,
            0,
            family,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if result != ERROR_INSUFFICIENT_BUFFER {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    for _ in 0..3 {
        if !(4..=MAX_BYTES).contains(&(bytes as usize)) {
            return Err(io::Error::other("TCP listener table size outside limit"));
        }
        let mut buffer = vec![0u32; (bytes as usize).div_ceil(4)];
        let capacity = buffer.len() * 4;
        // SAFETY: aligned, initialized allocation of at least the advertised size.
        let result = unsafe {
            GetExtendedTcpTable(
                buffer.as_mut_ptr().cast(),
                &mut bytes,
                0,
                family,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if result == ERROR_INSUFFICIENT_BUFFER {
            continue;
        }
        if result != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        let returned = bytes as usize;
        if returned < 4 || returned > capacity {
            return Err(io::Error::other("invalid TCP listener table length"));
        }
        let count = buffer[0] as usize;
        let base = buffer.as_ptr().cast::<u8>();
        let (offset, stride) = if family == u32::from(AF_INET) {
            (
                offset_of!(MIB_TCPTABLE_OWNER_PID, table),
                size_of::<MIB_TCPROW_OWNER_PID>(),
            )
        } else {
            (
                offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
                size_of::<MIB_TCP6ROW_OWNER_PID>(),
            )
        };
        let end = count
            .checked_mul(stride)
            .and_then(|n| n.checked_add(offset));
        if !matches!(end, Some(n) if n <= returned) {
            return Err(io::Error::other("invalid TCP listener row count"));
        }
        let mut rows = Vec::new();
        for index in 0..count {
            // SAFETY: checked complete row range in initialized buffer; C integer-only structs.
            let row = unsafe {
                let row = base.add(offset + index * stride);
                if family == u32::from(AF_INET) {
                    v4(ptr::read_unaligned(row.cast::<MIB_TCPROW_OWNER_PID>()))
                } else {
                    v6(ptr::read_unaligned(row.cast::<MIB_TCP6ROW_OWNER_PID>()))
                }
            }?;
            if ports.contains(&row.port) {
                rows.push(row);
            }
        }
        return Ok(rows);
    }
    Err(io::Error::other(
        "TCP listener table changed during sampling",
    ))
}

#[derive(Default)]
struct Counts {
    loopback: usize,
    wildcard: usize,
    other: usize,
    owners: Vec<u32>,
    owner_limit: bool,
    unknown_owner: usize,
}

impl Counts {
    fn record(&mut self, row: Listener) {
        match row.scope {
            Scope::Loopback => self.loopback += 1,
            Scope::Wildcard => self.wildcard += 1,
            Scope::Other => self.other += 1,
        }
        if row.pid == 0 {
            self.unknown_owner += 1;
        } else if !self.owners.contains(&row.pid) {
            if self.owners.len() < MAX_OWNERS {
                self.owners.push(row.pid);
            } else {
                self.owner_limit = true;
            }
        }
    }

    fn from_rows(rows: &[Listener], port: u16) -> Self {
        let mut counts = Self::default();
        for row in rows.iter().filter(|row| row.port == port) {
            counts.record(*row);
        }
        counts
    }
}

struct ProcessSnapshot(HANDLE);
impl Drop for ProcessSnapshot {
    fn drop(&mut self) {
        // SAFETY: owned ToolHelp snapshot handle.
        unsafe { CloseHandle(self.0) };
    }
}

fn tool_index(name: &str) -> Option<usize> {
    TOOLS.iter().position(|(_, names)| {
        names
            .iter()
            .any(|candidate| name.eq_ignore_ascii_case(candidate))
    })
}

const MAX_PUBLISHERS: usize = 4;

#[derive(Default)]
struct ProcessSample {
    counts: [usize; TOOLS.len()],
    publishers: Vec<(usize, crate::publisher::Status)>,
}

fn processes() -> io::Result<ProcessSample> {
    // SAFETY: local process metadata snapshot, no process open or memory access.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let snapshot = ProcessSnapshot(raw);
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut sample = ProcessSample::default();
    let mut candidates = Vec::new();
    // SAFETY: live snapshot and initialized writable entry.
    let mut ok = unsafe { Process32FirstW(snapshot.0, &mut entry) };
    for _ in 0..MAX_PROCESSES {
        if ok == 0 {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                Ok(finish_process_sample(sample, candidates))
            } else {
                Err(error)
            };
        }
        let end = entry
            .szExeFile
            .iter()
            .position(|unit| *unit == 0)
            .ok_or_else(|| io::Error::other("invalid process basename"))?;
        let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
        if let Some(index) = tool_index(&name) {
            sample.counts[index] += 1;
            if candidates.len() < MAX_PUBLISHERS {
                candidates.push((index, entry.th32ProcessID, name));
            }
        }
        // SAFETY: same live snapshot and entry.
        ok = unsafe { Process32NextW(snapshot.0, &mut entry) };
    }
    if ok == 0 && io::Error::last_os_error().raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
        return Ok(finish_process_sample(sample, candidates));
    }
    Err(io::Error::other(
        "process snapshot incomplete or over limit",
    ))
}

fn finish_process_sample(
    mut sample: ProcessSample,
    candidates: Vec<(usize, u32, String)>,
) -> ProcessSample {
    let start = std::time::Instant::now();
    for (index, pid, basename) in candidates {
        if start.elapsed() >= std::time::Duration::from_secs(2) {
            break;
        }
        sample
            .publishers
            .push((index, crate::publisher::sample(pid, &basename)));
    }
    sample
}

impl ProcessSample {
    fn publisher_counts(&self) -> (usize, usize, usize, usize) {
        let verified = self
            .publishers
            .iter()
            .filter(|(_, s)| matches!(s, crate::publisher::Status::Verified(_)))
            .count();
        let not_verified = self
            .publishers
            .iter()
            .filter(|(_, s)| matches!(s, crate::publisher::Status::NotVerified))
            .count();
        let unavailable = self.publishers.len() - verified - not_verified;
        let skipped = self.counts.iter().sum::<usize>() - self.publishers.len();
        (verified, not_verified, unavailable, skipped)
    }

    fn publisher_display(&self, local_details: bool) -> String {
        let (verified, not_verified, unavailable, skipped) = self.publisher_counts();
        let mut text = crate::trf!(
            "Publisher file checks: verified={verified} not_verified={not_verified} unavailable={unavailable} skipped={skipped}\r\n",
            "Проверка издателей файлов: подтверждено={verified}, не подтверждено={not_verified}, недоступно={unavailable}, пропущено={skipped}\r\n"
        );
        if local_details {
            for (index, status) in &self.publishers {
                if let crate::publisher::Status::Verified(subject) = status {
                    let _ = write!(
                        text,
                        "{}: {} {subject}\r\n",
                        TOOLS[*index].0,
                        crate::tr!(
                            "verified file certificate subject:",
                            "имя в проверенном сертификате файла:"
                        )
                    );
                }
            }
        }
        text
    }
}

struct Inventory {
    ipv4: io::Result<Vec<Listener>>,
    ipv6: io::Result<Vec<Listener>>,
    tools: io::Result<ProcessSample>,
    services: crate::source_health::InventoryServices,
}

impl Inventory {
    fn read() -> Self {
        let ports = PORTS.map(|(_, port)| port);
        Self {
            ipv4: table(u32::from(AF_INET), &ports),
            ipv6: table(u32::from(AF_INET6), &ports),
            tools: processes(),
            services: crate::source_health::inventory_services(),
        }
    }

    fn incomplete(&self) -> bool {
        self.ipv4.is_err()
            || self.ipv6.is_err()
            || self.tools.is_err()
            || self.services.incomplete()
    }

    fn overview(&self) -> String {
        let mut text = String::new();
        let families = usize::from(self.ipv4.is_ok()) + usize::from(self.ipv6.is_ok());
        let _ = write!(
            text,
            "{} {families}/2\r\n",
            crate::tr!("IP families sampled:", "Проверено семейств IP:")
        );
        for (name, port) in PORTS {
            if families == 0 {
                let _ = write!(
                    text,
                    "{name} ({port}): {}\r\n",
                    crate::tr!("unknown", "неизвестно")
                );
                continue;
            }
            let mut loopback = 0;
            let mut other = 0;
            for rows in [&self.ipv4, &self.ipv6]
                .into_iter()
                .filter_map(|sample| sample.as_ref().ok())
            {
                let counts = Counts::from_rows(rows, port);
                loopback += counts.loopback;
                other += counts.wildcard + counts.other;
            }
            let _ = write!(
                text,
                "{name} ({port}): {}={loopback}, {}={other}{}\r\n",
                crate::tr!("loopback", "loopback"),
                crate::tr!("non-loopback", "вне loopback"),
                if families == 1 {
                    crate::tr!(" (partial)", " (неполная выборка)")
                } else {
                    ""
                }
            );
        }
        let names = match &self.tools {
            Ok(sample) => {
                let names = TOOLS
                    .into_iter()
                    .zip(&sample.counts)
                    .filter(|(_, count)| **count != 0)
                    .map(|((name, _), _)| name)
                    .collect::<Vec<_>>();
                if names.is_empty() {
                    crate::tr!("none in sample", "нет в выборке").into()
                } else {
                    names.join(", ")
                }
            }
            Err(_) => crate::tr!("unknown", "неизвестно").into(),
        };
        if let Ok(sample) = &self.tools {
            text.push_str(&sample.publisher_display(false));
        }
        let _ = write!(
            text,
            "{} {names}\r\n{}\r\n{}",
            crate::tr!(
                "Remote tool name hints:",
                "Совпадения имён удалённых инструментов:"
            ),
            self.services.overview(),
            crate::tr!(
                "File signature checks are cache-only, without revocation checking; not running-image identity or vendor match. Listener and name hints do not establish remote reachability or active sessions.",
                "Подписи файлов проверяются по локальному кэшу без проверки отзыва; это не подтверждает исполняемый образ или соответствие издателю. Сокеты и имена не доказывают сетевую доступность или активные сеансы."
            )
        );
        text
    }

    fn display(&self, local_details: bool) -> String {
        let mut text = String::new();
        for (family, sample) in [("IPv4", &self.ipv4), ("IPv6", &self.ipv6)] {
            if let Ok(rows) = sample {
                for (name, port) in PORTS {
                    let c = Counts::from_rows(rows, port);
                    let _ = write!(
                        text,
                        "{family} TCP {port} ({name}): loopback={} wildcard={} other={} unknown_owner={}\r\n",
                        c.loopback, c.wildcard, c.other, c.unknown_owner
                    );
                    if local_details && !c.owners.is_empty() {
                        let _ = writeln!(
                            text,
                            "  {} {:?}{}\r",
                            crate::tr!("Sampled owner PIDs:", "PID владельцев в выборке:"),
                            c.owners,
                            if c.owner_limit { " +" } else { "" }
                        );
                    }
                }
            } else {
                let _ = write!(
                    text,
                    "{family}: {}\r\n",
                    crate::tr!(
                        "listener sample unavailable",
                        "выборка слушающих сокетов недоступна"
                    )
                );
            }
        }
        if let Ok(sample) = &self.tools {
            for ((name, _), count) in TOOLS.into_iter().zip(&sample.counts) {
                let _ = write!(
                    text,
                    "{name}: {}={count}\r\n",
                    crate::tr!("process name matches", "совпадений имени процесса")
                );
            }
        } else {
            text.push_str(crate::tr!(
                "Process name sample unavailable.\r\n",
                "Выборка имён процессов недоступна.\r\n"
            ));
        }
        if let Ok(sample) = &self.tools {
            text.push_str(&sample.publisher_display(local_details));
        }
        text.push_str(&self.services.display());
        text.push_str(crate::tr!(
            "\r\nSampled listeners and name/service matches. Cache-only file signatures without revocation checks; not running-image identity or expected vendor match. No proof of network reachability, installation completeness or active remote sessions.",
            "\r\nВыборка слушающих сокетов и совпадений имён процессов/служб. Подписи файлов по локальному кэшу без проверки отзыва; не доказательство исполняемого образа или соответствия издателю. Не доказательство сетевой доступности, полноты инвентаризации или активных удалённых сеансов."
        ));
        text
    }
}

pub(crate) fn sample_display() -> crate::localization::Localized {
    let inventory = Inventory::read();
    crate::localization::Localized::render(|| inventory.display(true))
        .with_overview(|| inventory.overview())
}

pub(crate) fn run() -> io::Result<()> {
    let inventory = Inventory::read();
    println!("{}", inventory.display(false));
    if inventory.incomplete() {
        Err(io::Error::other("Remote access inventory incomplete"))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn exact_names_and_scopes() {
        assert_eq!(tool_index("ANYDESK.EXE"), Some(0));
        assert_eq!(tool_index("anydesk-helper.exe"), None);
        assert_eq!(scope_v4([127, 2, 3, 4]), Scope::Loopback);
        assert_eq!(scope_v4([0; 4]), Scope::Wildcard);
        assert_eq!(scope_v4([10, 0, 0, 1]), Scope::Other);
        assert_eq!(scope_v6(Ipv6Addr::LOCALHOST.octets()), Scope::Loopback);
        assert_eq!(scope_v6(Ipv6Addr::UNSPECIFIED.octets()), Scope::Wildcard);
        assert_eq!(
            scope_v6(Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets()),
            Scope::Loopback
        );
        assert_eq!(decode_port(u32::from(3389u16.to_be())), 3389);
        assert_eq!(decode_port(0xabcd0000 | u32::from(3389u16.to_be())), 3389);
    }

    #[test]
    fn native_owned_loopback_listeners() {
        for (address, family) in [
            ("127.0.0.1:0", u32::from(AF_INET)),
            ("[::1]:0", u32::from(AF_INET6)),
        ] {
            let listener = TcpListener::bind(address).expect("owned loopback listener");
            let port = listener.local_addr().unwrap().port();
            let pid = std::process::id();
            let matches = |rows: Vec<Listener>| {
                rows.into_iter()
                    .any(|row| row.port == port && row.pid == pid && row.scope == Scope::Loopback)
            };
            let selected = table(family, &[port]).expect("native listener table");
            assert!(selected.iter().all(|row| row.port == port));
            assert!(matches(selected));
            assert!(table(family, &[]).expect("empty port selection").is_empty());
            drop(listener);
            assert!(!matches(
                table(family, &[port]).expect("native post-close listener table")
            ));
        }
    }

    #[test]
    fn publisher_aggregate_bounds_and_local_only_subject() {
        let sample = ProcessSample {
            counts: [6, 0, 0, 0, 0, 0, 0],
            publishers: vec![
                (0, crate::publisher::Status::Verified("Test Vendor".into())),
                (0, crate::publisher::Status::NotVerified),
                (0, crate::publisher::Status::Unavailable),
            ],
        };
        assert_eq!(sample.publisher_counts(), (1, 1, 1, 3));
        assert!(sample.publisher_display(true).contains("Test Vendor"));
        assert!(!sample.publisher_display(false).contains("Test Vendor"));
    }

    #[test]
    fn owner_list_is_bounded() {
        let mut counts = Counts::default();
        for pid in 1..=16 {
            counts.record(Listener {
                port: 3389,
                scope: Scope::Loopback,
                pid,
            });
        }
        assert_eq!(counts.loopback, 16);
        assert_eq!(counts.owners.len(), MAX_OWNERS);
        assert!(counts.owner_limit);
    }
}
