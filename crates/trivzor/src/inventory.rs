//! Passive TCP state and remote-tool name inventory; not session attribution.
use std::fmt::Write as _;
use std::mem::{offset_of, size_of};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::{io, ptr};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_FILES, ERROR_SUCCESS, FILETIME, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LISTEN, MIB_TCP6ROW_OWNER_PID,
    MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_CLASS,
    TCP_TABLE_OWNER_PID_CONNECTIONS, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{
    GetProcessId, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, WaitForSingleObject,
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

enum TcpRow {
    V4(MIB_TCPROW_OWNER_PID),
    V6(MIB_TCP6ROW_OWNER_PID),
}

fn visit_table(
    family: u32,
    kind: TCP_TABLE_CLASS,
    mut visit: impl FnMut(TcpRow) -> io::Result<()>,
) -> io::Result<()> {
    if family != u32::from(AF_INET) && family != u32::from(AF_INET6) {
        return Err(io::Error::other("unsupported TCP family"));
    }
    let mut bytes = 0u32;
    // SAFETY: null sizing request; read-only local TCP table.
    let result = unsafe { GetExtendedTcpTable(ptr::null_mut(), &mut bytes, 0, family, kind, 0) };
    if result != ERROR_INSUFFICIENT_BUFFER {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    for _ in 0..3 {
        if !(4..=MAX_BYTES).contains(&(bytes as usize)) {
            return Err(io::Error::other("TCP table size outside limit"));
        }
        let mut buffer = vec![0u32; (bytes as usize).div_ceil(4)];
        let capacity = buffer.len() * 4;
        // SAFETY: aligned, initialized allocation of at least the advertised size.
        let result = unsafe {
            GetExtendedTcpTable(buffer.as_mut_ptr().cast(), &mut bytes, 0, family, kind, 0)
        };
        if result == ERROR_INSUFFICIENT_BUFFER {
            continue;
        }
        if result != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        let returned = bytes as usize;
        if returned < 4 || returned > capacity {
            return Err(io::Error::other("invalid TCP table length"));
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
            return Err(io::Error::other("invalid TCP row count"));
        }
        for index in 0..count {
            // SAFETY: checked complete row range in initialized buffer; C integer-only structs.
            let row = unsafe {
                let row = base.add(offset + index * stride);
                if family == u32::from(AF_INET) {
                    TcpRow::V4(ptr::read_unaligned(row.cast::<MIB_TCPROW_OWNER_PID>()))
                } else {
                    TcpRow::V6(ptr::read_unaligned(row.cast::<MIB_TCP6ROW_OWNER_PID>()))
                }
            };
            visit(row)?;
        }
        return Ok(());
    }
    Err(io::Error::other("TCP table changed during sampling"))
}

fn table(family: u32, ports: &[u16]) -> io::Result<Vec<Listener>> {
    let mut rows = Vec::new();
    visit_table(family, TCP_TABLE_OWNER_PID_LISTENER, |row| {
        let row = match row {
            TcpRow::V4(row) => v4(row),
            TcpRow::V6(row) => v6(row),
        }?;
        if ports.contains(&row.port) {
            rows.push(row);
        }
        Ok(())
    })?;
    Ok(rows)
}

#[derive(Default)]
struct Established {
    loopback: usize,
    non_loopback: usize,
    unknown_peer: usize,
    unknown_owner: usize,
    owners: Vec<u32>,
    owner_limit: bool,
}

impl Established {
    fn record(&mut self, peer: Scope, pid: u32) {
        match peer {
            Scope::Loopback => self.loopback += 1,
            Scope::Wildcard => self.unknown_peer += 1,
            Scope::Other => self.non_loopback += 1,
        }
        if pid == 0 {
            self.unknown_owner += 1;
        } else if peer == Scope::Other && !self.owners.contains(&pid) {
            if self.owners.len() < MAX_OWNERS {
                self.owners.push(pid);
            } else {
                self.owner_limit = true;
            }
        }
    }

    fn total(&self) -> usize {
        self.loopback + self.non_loopback + self.unknown_peer
    }
}

// A handle pins the process object, not the original TCP row. Only a
// second sample taken while this exact process is alive can be associated.
pub(crate) struct ProcessIdentity {
    handle: HANDLE,
    pid: u32,
    created: u64,
}

impl ProcessIdentity {
    pub(crate) fn open(pid: u32) -> io::Result<Self> {
        if pid == 0 || pid == 4 {
            return Err(io::Error::other("unsupported process identity"));
        }
        // SAFETY: limited query and zero-time wait only; no inherited handle.
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut identity = Self {
            handle,
            pid,
            created: 0,
        };
        identity.created = identity.creation_time()?;
        if !identity.live() {
            return Err(io::Error::other("process identity unavailable"));
        }
        Ok(identity)
    }

    fn creation_time(&self) -> io::Result<u64> {
        let mut created = FILETIME::default();
        let mut exited = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: owned process query handle, initialized writable outputs.
        let ok = unsafe {
            GetProcessTimes(
                self.handle,
                &mut created,
                &mut exited,
                &mut kernel,
                &mut user,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let stamp = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        if stamp == 0 {
            return Err(io::Error::other("invalid process creation time"));
        }
        Ok(stamp)
    }

    pub(crate) fn live(&self) -> bool {
        // SAFETY: owned handle with query/synchronize rights; timeout zero.
        let before = unsafe { WaitForSingleObject(self.handle, 0) };
        if before != WAIT_TIMEOUT || unsafe { GetProcessId(self.handle) } != self.pid {
            return false;
        }
        self.creation_time()
            .is_ok_and(|stamp| stamp == self.created)
            && unsafe { WaitForSingleObject(self.handle, 0) } == WAIT_TIMEOUT
    }
}

impl Drop for ProcessIdentity {
    fn drop(&mut self) {
        // SAFETY: owned non-inheritable process handle, closed exactly once.
        unsafe { CloseHandle(self.handle) };
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionRelation {
    Same,
    Other,
    Unknown,
}

fn session_id(pid: u32) -> Option<u32> {
    let mut id = u32::MAX;
    // SAFETY: bounded read-only PID query with a writable scalar; no session content.
    (unsafe { ProcessIdToSessionId(pid, &mut id) } != 0 && id != u32::MAX).then_some(id)
}

fn session_relation(caller: Option<u32>, owner: Option<u32>) -> SessionRelation {
    match (caller, owner) {
        (Some(caller), Some(owner)) if caller == owner => SessionRelation::Same,
        (Some(_), Some(_)) => SessionRelation::Other,
        _ => SessionRelation::Unknown,
    }
}

#[derive(Clone, Copy)]
struct OwnerCheck {
    selected: usize,
    verified: usize,
    same_session: usize,
    other_session: usize,
    session_unknown: usize,
    capped: bool,
}

fn recheck_owners(
    family: u32,
    pids: &[u32],
    capped: bool,
    peer_scope: Scope,
) -> io::Result<OwnerCheck> {
    if pids.len() > MAX_OWNERS {
        return Err(io::Error::other("owner recheck outside bounds"));
    }
    let identities: Vec<_> = pids
        .iter()
        .filter_map(|&pid| ProcessIdentity::open(pid).ok())
        .collect();
    let mut found = [false; MAX_OWNERS];
    if !identities.is_empty() {
        visit_table(family, TCP_TABLE_OWNER_PID_CONNECTIONS, |row| {
            let (state, pid, _, peer) = connection_row(row);
            if state == MIB_TCP_STATE_ESTAB as u32 && peer == peer_scope {
                for (index, identity) in identities.iter().enumerate() {
                    if identity.pid == pid {
                        found[index] = true;
                    }
                }
            }
            Ok(())
        })?;
    }
    let caller_session = session_id(std::process::id());
    let mut check = OwnerCheck {
        selected: pids.len(),
        verified: 0,
        same_session: 0,
        other_session: 0,
        session_unknown: 0,
        capped,
    };
    for (identity, seen) in identities.iter().zip(found) {
        if !seen || !identity.live() {
            continue;
        }
        let relation = session_relation(caller_session, session_id(identity.pid));
        if !identity.live() {
            continue;
        }
        check.verified += 1;
        match relation {
            SessionRelation::Same => check.same_session += 1,
            SessionRelation::Other => check.other_session += 1,
            SessionRelation::Unknown => check.session_unknown += 1,
        }
    }
    Ok(check)
}

fn connection_row(row: TcpRow) -> (u32, u32, u16, Scope) {
    match row {
        TcpRow::V4(row) => (
            row.dwState,
            row.dwOwningPid,
            decode_port(row.dwLocalPort),
            scope_v4(row.dwRemoteAddr.to_ne_bytes()),
        ),
        TcpRow::V6(row) => (
            row.dwState,
            row.dwOwningPid,
            decode_port(row.dwLocalPort),
            scope_v6(row.ucRemoteAddr),
        ),
    }
}

// Select only ESTABLISHED rows. The selector isolates owned ephemeral
// endpoints in tests; production includes all rows.
fn established(family: u32, include: impl Fn(u32, u16) -> bool) -> io::Result<Established> {
    let mut counts = Established::default();
    visit_table(family, TCP_TABLE_OWNER_PID_CONNECTIONS, |row| {
        let (state, pid, port, peer) = connection_row(row);
        if state == MIB_TCP_STATE_ESTAB as u32 && include(pid, port) {
            counts.record(peer, pid);
        }
        Ok(())
    })?;
    Ok(counts)
}

// Test-only, exact owned IPv4 loopback endpoint pair. No endpoint data leaves
// this fixture, and the production inventory retains its aggregate contract.
#[cfg(test)]
pub(crate) fn fixture_tcp_pair(
    child_pid: u32,
    parent_port: u16,
    child_port: u16,
) -> io::Result<[usize; 2]> {
    let mut counts = [0; 2];
    let parent_pid = std::process::id();
    if child_pid == 0 || child_pid == parent_pid || parent_port == child_port {
        return Err(io::Error::other("invalid owned TCP fixture identity"));
    }
    visit_table(u32::from(AF_INET), TCP_TABLE_OWNER_PID_CONNECTIONS, |row| {
        let TcpRow::V4(row) = row else {
            return Err(io::Error::other("unexpected TCP fixture family"));
        };
        if row.dwState != MIB_TCP_STATE_ESTAB as u32
            || scope_v4(row.dwLocalAddr.to_ne_bytes()) != Scope::Loopback
            || scope_v4(row.dwRemoteAddr.to_ne_bytes()) != Scope::Loopback
        {
            return Ok(());
        }
        let local = decode_port(row.dwLocalPort);
        let remote = decode_port(row.dwRemotePort);
        if row.dwOwningPid == child_pid && local == child_port && remote == parent_port {
            counts[0] += 1;
        }
        if row.dwOwningPid == parent_pid && local == parent_port && remote == child_port {
            counts[1] += 1;
        }
        Ok(())
    })?;
    Ok(counts)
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

fn processes() -> io::Result<[usize; TOOLS.len()]> {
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
    let mut counts = [0; TOOLS.len()];
    // SAFETY: live snapshot and initialized writable entry.
    let mut ok = unsafe { Process32FirstW(snapshot.0, &mut entry) };
    for _ in 0..MAX_PROCESSES {
        if ok == 0 {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                Ok(counts)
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
            counts[index] += 1;
        }
        // SAFETY: same live snapshot and entry.
        ok = unsafe { Process32NextW(snapshot.0, &mut entry) };
    }
    if ok == 0 && io::Error::last_os_error().raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
        return Ok(counts);
    }
    Err(io::Error::other(
        "process snapshot incomplete or over limit",
    ))
}

struct Inventory {
    ipv4: io::Result<Vec<Listener>>,
    ipv6: io::Result<Vec<Listener>>,
    connections_v4: io::Result<Established>,
    connections_v6: io::Result<Established>,
    owner_checks: [Option<OwnerCheck>; 2],
    tools: io::Result<[usize; TOOLS.len()]>,
    services: crate::source_health::InventoryServices,
}

impl Inventory {
    fn read() -> Self {
        let ports = PORTS.map(|(_, port)| port);
        let connections_v4 = established(u32::from(AF_INET), |_, _| true);
        let connections_v6 = established(u32::from(AF_INET6), |_, _| true);
        let owner_checks = [
            (u32::from(AF_INET), &connections_v4),
            (u32::from(AF_INET6), &connections_v6),
        ]
        .map(|(family, sample)| {
            sample.as_ref().ok().and_then(|sample| {
                recheck_owners(family, &sample.owners, sample.owner_limit, Scope::Other).ok()
            })
        });
        Self {
            ipv4: table(u32::from(AF_INET), &ports),
            ipv6: table(u32::from(AF_INET6), &ports),
            connections_v4,
            connections_v6,
            owner_checks,
            tools: processes(),
            services: crate::source_health::inventory_services(),
        }
    }

    fn incomplete(&self) -> bool {
        self.ipv4.is_err()
            || self.ipv6.is_err()
            || self.connections_v4.is_err()
            || self.connections_v6.is_err()
            || self.owner_checks.iter().any(Option::is_none)
            || self.tools.is_err()
            || self.services.incomplete()
    }

    fn owner_check_display(&self) -> String {
        let mut text = String::new();
        for (family, sample) in ["IPv4", "IPv6"].into_iter().zip(&self.owner_checks) {
            let label = crate::tr!(
                "TCP non-loopback owner recheck (bounded)",
                "Повторная проверка владельцев TCP вне loopback (ограниченная)"
            );
            if let Some(sample) = sample {
                let _ = write!(
                    text,
                    "{family} {label}: selected={} live={} unresolved={} capped={} same_session={} other_session={} session_unknown={}\r\n",
                    sample.selected,
                    sample.verified,
                    sample.selected - sample.verified,
                    usize::from(sample.capped),
                    sample.same_session,
                    sample.other_session,
                    sample.session_unknown
                );
            } else {
                let _ = write!(
                    text,
                    "{family} {label}: {}\r\n",
                    crate::tr!("unavailable", "недоступна")
                );
            }
        }
        text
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
        let mut total = 0;
        let mut non_loopback = 0;
        let mut sampled = 0;
        for counts in [&self.connections_v4, &self.connections_v6]
            .into_iter()
            .filter_map(|result| result.as_ref().ok())
        {
            total += counts.total();
            non_loopback += counts.non_loopback;
            sampled += 1;
        }
        let _ = write!(
            text,
            "{} ",
            crate::tr!("Established TCP:", "Установленные TCP-соединения:")
        );
        if sampled == 0 {
            let _ = writeln!(text, "{}\r", crate::tr!("unknown", "неизвестно"));
        } else {
            let _ = writeln!(
                text,
                "{}={total}, {}={non_loopback} ({sampled}/2 IP)\r",
                crate::tr!("endpoints", "конечных точек"),
                crate::tr!("non-loopback peers", "узлов вне loopback")
            );
        }
        text.push_str(&self.owner_check_display());
        let names = match &self.tools {
            Ok(counts) => {
                let names = TOOLS
                    .into_iter()
                    .zip(counts)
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
        let _ = write!(
            text,
            "{} {names}\r\n{}\r\n{}",
            crate::tr!(
                "Remote tool name hints:",
                "Совпадения имён удалённых инструментов:"
            ),
            self.services.overview(),
            crate::tr!(
                "TCP state and name hints are not proof of remote control. Publisher unverified.",
                "Состояние TCP и совпадения имён не доказывают удалённое управление. Издатель не проверен."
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
        for (family, sample) in [
            ("IPv4", &self.connections_v4),
            ("IPv6", &self.connections_v6),
        ] {
            if let Ok(counts) = sample {
                let _ = write!(
                    text,
                    "{family} {}: loopback={} non_loopback={} unknown_peer={} unknown_owner={}\r\n",
                    crate::tr!(
                        "TCP established (sampled peer scope)",
                        "TCP установленные (выборка типов узлов)"
                    ),
                    counts.loopback,
                    counts.non_loopback,
                    counts.unknown_peer,
                    counts.unknown_owner
                );
                if local_details && !counts.owners.is_empty() {
                    let _ = writeln!(
                        text,
                        "  {} {:?}{}\r",
                        crate::tr!(
                            "Sampled non-loopback owner PIDs:",
                            "PID владельцев соединений вне loopback:"
                        ),
                        counts.owners,
                        if counts.owner_limit { " +" } else { "" }
                    );
                }
            } else {
                let _ = writeln!(
                    text,
                    "{family}: {}\r",
                    crate::tr!(
                        "established TCP sample unavailable",
                        "выборка установленных TCP-соединений недоступна"
                    )
                );
            }
        }
        text.push_str(&self.owner_check_display());
        text.push_str(crate::tr!(
            "Live owners are associated with the second sample only. Session counts compare Windows session membership with Trivzor; not proof of the same socket or a remote session.\r\n",
            "Живые владельцы связаны только с повторной выборкой. Счётчики сеансов сравнивают принадлежность к сеансу Windows с Trivzor; не доказательство того же сокета или удалённого сеанса.\r\n"
        ));
        if let Ok(counts) = &self.tools {
            for ((name, _), count) in TOOLS.into_iter().zip(counts) {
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
        text.push_str(&self.services.display());
        text.push_str(crate::tr!(
            "\r\nSampled TCP listeners, established endpoints and name/service hints. Publisher unverified. No proof of remote control, network reachability, installation completeness or active remote sessions.",
            "\r\nВыборка слушающих и установленных TCP-сокетов, совпадений имён процессов/служб. Издатель не проверен. Не доказательство удалённого управления, сетевой доступности, полноты инвентаризации или активных удалённых сеансов."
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
    use std::net::{TcpListener, TcpStream};
    use std::thread;
    use std::time::{Duration, Instant};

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
    fn native_owned_established_endpoints() {
        for (address, family) in [
            ("127.0.0.1:0", u32::from(AF_INET)),
            ("[::1]:0", u32::from(AF_INET6)),
        ] {
            let listener = TcpListener::bind(address).expect("owned loopback listener");
            let endpoint = listener.local_addr().unwrap();
            let pid = std::process::id();
            let sample = |ports: &[u16]| {
                established(family, |owner, port| owner == pid && ports.contains(&port))
                    .expect("native established table")
            };
            assert_eq!(sample(&[endpoint.port()]).total(), 0);
            let client = TcpStream::connect_timeout(&endpoint, Duration::from_secs(2))
                .expect("owned connection");
            let (server, _) = listener.accept().expect("owned accepted endpoint");
            let ports = [endpoint.port(), client.local_addr().unwrap().port()];
            let counts = sample(&ports);
            assert_eq!(counts.loopback, 2);
            assert_eq!(counts.total(), 2);
            assert_eq!(counts.unknown_owner, 0);
            assert!(counts.owners.is_empty());
            let check = recheck_owners(family, &[pid], false, Scope::Loopback)
                .expect("owned process identity recheck");
            assert_eq!((check.selected, check.verified), (1, 1));
            assert_eq!(
                (
                    check.same_session,
                    check.other_session,
                    check.session_unknown
                ),
                (1, 0, 0)
            );
            let unknown = recheck_owners(family, &[0, 4], true, Scope::Loopback)
                .expect("unsupported identity candidates");
            assert_eq!(
                (unknown.selected, unknown.verified, unknown.capped),
                (2, 0, true)
            );
            assert_eq!(
                (
                    unknown.same_session,
                    unknown.other_session,
                    unknown.session_unknown
                ),
                (0, 0, 0)
            );
            drop(client);
            drop(server);
            let deadline = Instant::now() + Duration::from_secs(2);
            while sample(&ports).total() != 0 {
                assert!(
                    Instant::now() < deadline,
                    "owned TCP endpoints did not close"
                );
                thread::sleep(Duration::from_millis(20));
            }
        }
    }

    #[test]
    #[ignore = "hosted same-host private IPv4 fixture only"]
    fn native_owned_non_loopback_endpoints() {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        assert_eq!(
            std::env::var("RUNNER_ENVIRONMENT").as_deref(),
            Ok("github-hosted")
        );
        let address: Ipv4Addr = std::env::var("TRIVZOR_CI_LOCAL_IPV4")
            .expect("independently selected local IPv4")
            .parse()
            .expect("numeric IPv4");
        assert!(address.is_private());
        let listener = TcpListener::bind((address, 0)).expect("owned private local listener");
        let endpoint = listener.local_addr().expect("bound local endpoint");
        assert!(
            endpoint.ip() == std::net::IpAddr::V4(address),
            "bound address mismatch"
        );
        let pid = std::process::id();
        let family = u32::from(AF_INET);
        let sample = |ports: &[u16]| {
            established(family, |owner, port| owner == pid && ports.contains(&port))
                .expect("native owned endpoint table")
        };
        assert_eq!(sample(&[endpoint.port()]).total(), 0);
        // Connect only to our successfully bound, exact local address.
        let client = TcpStream::connect_timeout(&endpoint, Duration::from_secs(2))
            .expect("owned same-host connection");
        let (server, peer) = listener.accept().expect("owned accepted endpoint");
        assert!(
            peer == client.local_addr().expect("owned client address"),
            "owned peer mismatch"
        );
        assert!(
            server.local_addr().expect("owned server address") == endpoint,
            "owned server mismatch"
        );
        let ports = [endpoint.port(), peer.port()];
        let counts = sample(&ports);
        assert_eq!(counts.total(), 2);
        assert_eq!(counts.non_loopback, 2);
        assert_eq!(counts.unknown_owner, 0);
        assert!(counts.owners.as_slice() == [pid], "owned process mismatch");
        assert!(!counts.owner_limit);
        let check = recheck_owners(family, &counts.owners, false, Scope::Other)
            .expect("owned process/session recheck");
        assert_eq!(
            (check.selected, check.verified, check.same_session),
            (1, 1, 1)
        );
        assert_eq!((check.other_session, check.session_unknown), (0, 0));
        drop(client);
        drop(server);
        drop(listener);
        let deadline = Instant::now() + Duration::from_secs(2);
        while sample(&ports).total() != 0 {
            assert!(Instant::now() < deadline, "owned endpoints did not close");
            thread::sleep(Duration::from_millis(20));
        }
        let closed =
            recheck_owners(family, &[pid], false, Scope::Other).expect("owned post-close recheck");
        assert_eq!((closed.selected, closed.verified), (1, 0));
        println!(
            "Same-host private IPv4: idle=0 connected=2 closed=0; one same-session live owner; no remote-control or traffic-content claim."
        );
    }

    #[test]
    fn session_membership_is_independent_of_remote_activity() {
        use SessionRelation::*;
        assert_eq!(session_relation(Some(1), Some(1)), Same);
        assert_eq!(session_relation(Some(0), Some(0)), Same);
        assert_eq!(session_relation(Some(1), Some(0)), Other);
        assert_eq!(session_relation(Some(1), None), Unknown);
        assert_eq!(session_relation(None, Some(1)), Unknown);
        assert_eq!(session_relation(None, None), Unknown);
    }

    #[test]
    fn established_scope_and_owner_bounds() {
        let mut counts = Established::default();
        counts.record(Scope::Loopback, 7);
        counts.record(Scope::Wildcard, 0);
        for pid in 1..=16 {
            counts.record(Scope::Other, pid);
        }
        counts.record(Scope::Other, 1);
        assert_eq!(counts.total(), 19);
        assert_eq!(counts.non_loopback, 17);
        assert_eq!(counts.unknown_peer, 1);
        assert_eq!(counts.unknown_owner, 1);
        assert_eq!(counts.owners.len(), MAX_OWNERS);
        assert!(counts.owner_limit);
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
