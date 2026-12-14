//! Test-only, explicitly authorized same-host RPC metadata experiment.
use crate::snapshot::{Handle, wide};
use std::mem::size_of;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use std::{io, ptr, thread};
use windows_sys::Win32::System::Diagnostics::Etw::*;
use windows_sys::Win32::System::EventLog::*;
use windows_sys::core::GUID;

const RPC_PROVIDER: GUID = GUID::from_u128(0x6ad52b32_d609_4be9_ae07_ce8dae937e39);
const EVEN6: [u8; 16] = [
    0xf7, 0xaf, 0xbe, 0xf6, 0x19, 0x1e, 0xbb, 0x4f, 0x9f, 0x8f, 0xb8, 0x9e, 0x20, 0x18, 0x33, 0x7c,
];
static SERVER_PID: AtomicU32 = AtomicU32::new(0);
static CLIENT: AtomicU32 = AtomicU32::new(0);
static SERVER: AtomicU32 = AtomicU32::new(0);
static REJECTED: AtomicU32 = AtomicU32::new(0);
// Direction (client/server), procedure (17/18/other), protocol (0..7/other).
// Numeric protocol codes are observations, not proof of network origin.
const PROTOCOL_BUCKETS: usize = 9;
const PROCEDURE_BUCKETS: usize = 3;
const HISTOGRAM_SIZE: usize = 2 * PROCEDURE_BUCKETS * PROTOCOL_BUCKETS;
static METHODS: [AtomicU32; HISTOGRAM_SIZE] = [const { AtomicU32::new(0) }; HISTOGRAM_SIZE];

fn procedure_bucket(procedure: u32) -> usize {
    match procedure {
        17 => 0,
        18 => 1,
        _ => 2,
    }
}

fn protocol_bucket(protocol: u32) -> usize {
    if protocol < 8 { protocol as usize } else { 8 }
}

fn method_index(side: usize, procedure: u32, protocol: u32) -> usize {
    (side * PROCEDURE_BUCKETS + procedure_bucket(procedure)) * PROTOCOL_BUCKETS
        + protocol_bucket(protocol)
}

// SAFETY: event must be a live borrowed ETW record during its callback.
// Only the caller's manifest-preflighted fixed-size property is requested.
unsafe fn fixed_property<const N: usize>(event: *mut EVENT_RECORD, name: &str) -> Option<[u8; N]> {
    let name = wide(name);
    let property = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: name.as_ptr() as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    let expected = u32::try_from(N).ok()?;
    let mut length = 0u32;
    // SAFETY: live borrowed event, one initialized descriptor and writable size.
    let status = unsafe { TdhGetPropertySize(event, 0, ptr::null(), 1, &property, &mut length) };
    if status != 0 || length != expected {
        return None;
    }
    let mut value = [0u8; N];
    // SAFETY: exact checked property length, writable stack output, live event.
    let status = unsafe {
        TdhGetProperty(
            event,
            0,
            ptr::null(),
            1,
            &property,
            length,
            value.as_mut_ptr(),
        )
    };
    (status == 0).then_some(value)
}

fn same_guid(left: &GUID, right: &GUID) -> bool {
    left.data1 == right.data1
        && left.data2 == right.data2
        && left.data3 == right.data3
        && left.data4 == right.data4
}

fn increment(counter: &AtomicU32) {
    // At most one consumer thread. Saturate rather than wrapping on an extreme burst.
    let old = counter.load(Ordering::Relaxed);
    counter.store(old.saturating_add(1), Ordering::Relaxed);
}

unsafe extern "system" fn record(event: *mut EVENT_RECORD) {
    if event.is_null() {
        increment(&REJECTED);
        return;
    }
    // SAFETY: ETW lends this event record only for the callback.
    let header = unsafe { &(*event).EventHeader };
    if !same_guid(&header.ProviderId, &RPC_PROVIDER) {
        return;
    }
    let descriptor = &header.EventDescriptor;
    let (counter, side) = match (descriptor.Id, header.ProcessId) {
        (5, pid) if pid == std::process::id() => (&CLIENT, 0),
        (6, pid) if pid == SERVER_PID.load(Ordering::Relaxed) => (&SERVER, 1),
        _ => return,
    };
    if descriptor.Version != 1 || descriptor.Opcode != 1 {
        increment(&REJECTED);
        return;
    }
    // SAFETY: callback owns the borrowed record lifetime; preflight verifies
    // these exact fixed-size field types. No raw UserData or string fields.
    let Some(interface) = (unsafe { fixed_property::<16>(event, "InterfaceUuid") }) else {
        increment(&REJECTED);
        return;
    };
    if interface != EVEN6 {
        return;
    }
    // SAFETY: same live record; only two manifest-typed UInt32 properties.
    let (Some(procedure), Some(protocol)) = (unsafe {
        (
            fixed_property::<4>(event, "ProcNum"),
            fixed_property::<4>(event, "Protocol"),
        )
    }) else {
        increment(&REJECTED);
        return;
    };
    increment(counter);
    increment(
        &METHODS[method_index(
            side,
            u32::from_le_bytes(procedure),
            u32::from_le_bytes(protocol),
        )],
    );
}

#[derive(Debug)]
struct Counts {
    client: u32,
    server: u32,
    rejected: u32,
    methods: [u32; HISTOGRAM_SIZE],
}

impl Counts {
    fn has_client_method(&self, procedure: u32) -> bool {
        let start = method_index(0, procedure, 0);
        self.methods[start..start + PROTOCOL_BUCKETS]
            .iter()
            .any(|count| *count > 0)
    }

    fn print_methods(&self) {
        let (rows, remainder) = self.methods.as_chunks::<PROTOCOL_BUCKETS>();
        debug_assert!(remainder.is_empty());
        for (index, row) in rows.iter().enumerate() {
            let side = if index < PROCEDURE_BUCKETS {
                "client"
            } else {
                "server"
            };
            let method = ["17", "18", "other"][index % PROCEDURE_BUCKETS];
            println!("MS-EVEN6 {side} procedure={method}; protocol buckets 0..7, other: {row:?}");
        }
    }
}

#[test]
fn rpc_histogram_buckets_are_bounded() {
    assert_eq!(method_index(0, 17, 0), 0);
    assert_eq!(method_index(0, 18, 7), 16);
    assert_eq!(method_index(1, u32::MAX, u32::MAX), HISTOGRAM_SIZE - 1);
    assert_eq!(method_index(1, 0, 8), method_index(1, u32::MAX, u32::MAX));
}

fn sample(
    server_pid: u32,
    action: impl FnOnce() -> io::Result<()>,
) -> io::Result<(Counts, io::Result<()>)> {
    CLIENT.store(0, Ordering::Relaxed);
    SERVER.store(0, Ordering::Relaxed);
    REJECTED.store(0, Ordering::Relaxed);
    SERVER_PID.store(server_pid, Ordering::Relaxed);
    for counter in &METHODS {
        counter.store(0, Ordering::Relaxed);
    }
    let (loss, result) = crate::etw_probe::interval(
        &RPC_PROVIDER,
        [5, 6],
        Some(&[std::process::id(), server_pid]),
        0,
        Some(record),
        action,
    )?;
    let counts = Counts {
        client: CLIENT.load(Ordering::Relaxed),
        server: SERVER.load(Ordering::Relaxed),
        rejected: REJECTED.load(Ordering::Relaxed),
        methods: std::array::from_fn(|index| METHODS[index].load(Ordering::Relaxed)),
    };
    println!(
        "ETW loss counters: {loss:?}; client={}, server={}, rejected={}",
        counts.client, counts.server, counts.rejected
    );
    counts.print_methods();
    if loss != (0, 0, 0) || counts.rejected != 0 {
        return Err(io::Error::other("ETW interval incomplete"));
    }
    Ok((counts, result))
}

fn read_log_metadata(loopback: bool) -> io::Result<()> {
    let mut server = wide("localhost");
    let remote = if loopback {
        let login = EVT_RPC_LOGIN {
            Server: server.as_mut_ptr(),
            User: ptr::null_mut(),
            Domain: ptr::null_mut(),
            Password: ptr::null_mut(),
            Flags: EvtRpcLoginAuthNegotiate,
        };
        // SAFETY: local loopback only; default current identity, no supplied
        // credentials, NUL-terminated server and valid login during the call.
        let handle = unsafe { EvtOpenSession(EvtRpcLogin, ptr::from_ref(&login).cast(), 0, 0) };
        if handle == 0 {
            return Err(io::Error::last_os_error());
        }
        Some(Handle(handle))
    } else {
        None
    };
    let channel = wide("Application");
    // SAFETY: local or owned loopback session and fixed public channel name.
    let raw = unsafe {
        EvtOpenLog(
            remote.as_ref().map_or(0, |session| session.0),
            channel.as_ptr(),
            EvtOpenChannelPath,
        )
    };
    if raw == 0 {
        return Err(io::Error::last_os_error());
    }
    let log = Handle(raw);
    let mut value = EVT_VARIANT::default();
    let mut used = 0;
    // SAFETY: valid log, writable fixed-size numeric metadata buffer; no records.
    let ok = unsafe {
        EvtGetLogInfo(
            log.0,
            EvtLogNumberOfLogRecords,
            size_of::<EVT_VARIANT>() as u32,
            &mut value,
            &mut used,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if value.Type != EvtVarTypeUInt64 as u32 {
        return Err(io::Error::other("unexpected log metadata type"));
    }
    Ok(())
}

#[test]
#[ignore = "explicitly authorized disposable Windows CI fixture only"]
fn controlled_eventlog_rpc_metadata() {
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    let pid: u32 = std::env::var("TRIVZOR_CI_RPC_PROBE")
        .expect("fixture service PID")
        .parse()
        .expect("numeric fixture service PID");
    assert_ne!(pid, 0);
    assert_ne!(pid, std::process::id());

    let (idle, result) = sample(pid, || {
        thread::sleep(Duration::from_millis(1200));
        Ok(())
    })
    .expect("idle ETW interval");
    result.expect("idle control");
    assert_eq!(
        idle.client, 0,
        "unexpected idle client interface observation"
    );

    let (local, result) = sample(pid, || read_log_metadata(false)).expect("local ETW interval");
    result.expect("local read-only log metadata API");
    println!("Local metadata API completed; starts are not outcomes.");
    assert!(
        local.has_client_method(17) && local.has_client_method(18),
        "local read-only API lacks expected MS-EVEN6 procedure observations"
    );
    let (loopback, result) =
        sample(pid, || read_log_metadata(true)).expect("loopback ETW interval");
    match result {
        Ok(()) => {
            println!("Loopback metadata API completed; not remote origin.");
            assert!(
                loopback.has_client_method(17) && loopback.has_client_method(18),
                "loopback API lacks expected MS-EVEN6 procedure observations"
            );
        }
        Err(error) => println!("Loopback API unavailable: {error}"),
    }
    assert!(
        local.client > 0 || loopback.client > 0,
        "controlled client interface not observed"
    );
    println!("Client method evidence observed; server counts require independent attribution.");
}
