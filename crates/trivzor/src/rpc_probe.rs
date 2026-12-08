//! Test-only, explicitly authorized same-host RPC metadata experiment.
use crate::snapshot::{Handle, wide};
use std::mem::{offset_of, size_of};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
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
    let counter = match (descriptor.Id, header.ProcessId) {
        (5, pid) if pid == std::process::id() => &CLIENT,
        (6, pid) if pid == SERVER_PID.load(Ordering::Relaxed) => &SERVER,
        _ => return,
    };
    if descriptor.Version != 1 || descriptor.Opcode != 1 {
        increment(&REJECTED);
        return;
    }
    // Read one manifest-typed fixed-size property. Never access raw UserData,
    // address, endpoint, options, image name, authentication or other fields.
    let name = wide("InterfaceUuid");
    let property = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: name.as_ptr() as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    let mut length = 0u32;
    // SAFETY: live borrowed event, one initialized descriptor and writable size.
    let status = unsafe { TdhGetPropertySize(event, 0, ptr::null(), 1, &property, &mut length) };
    if status != 0 || length != 16 {
        increment(&REJECTED);
        return;
    }
    let mut interface = [0u8; 16];
    // SAFETY: exact checked property length, writable stack output, live event.
    let status = unsafe {
        TdhGetProperty(
            event,
            0,
            ptr::null(),
            1,
            &property,
            length,
            interface.as_mut_ptr(),
        )
    };
    if status != 0 {
        increment(&REJECTED);
    } else if interface == EVEN6 {
        increment(counter);
    }
}

#[repr(C)]
struct Properties {
    native: EVENT_TRACE_PROPERTIES,
    name: [u16; 128],
}

impl Properties {
    fn new() -> Self {
        let mut value = Self {
            native: EVENT_TRACE_PROPERTIES::default(),
            name: [0; 128],
        };
        value.native.Wnode.BufferSize = size_of::<Self>() as u32;
        value.native.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        value.native.Wnode.ClientContext = 1;
        value.native.LoggerNameOffset = offset_of!(Self, name) as u32;
        value.native.BufferSize = 64;
        value.native.MinimumBuffers = 4;
        value.native.MaximumBuffers = 16;
        value.native.FlushTimer = 1;
        value.native.LogFileMode =
            EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING;
        value
    }
}

#[repr(C)]
struct EventIds {
    filter_in: u8,
    reserved: u8,
    count: u16,
    ids: [u16; 2],
}

struct Session {
    handle: CONTROLTRACE_HANDLE,
    active: bool,
}

impl Session {
    fn open(name: &[u16]) -> io::Result<Self> {
        let mut handle = CONTROLTRACE_HANDLE::default();
        let mut properties = Properties::new();
        // SAFETY: full initialized properties and appended name storage; name
        // is NUL terminated. StartTrace refuses existing session names.
        let status = unsafe { StartTraceW(&mut handle, name.as_ptr(), &mut properties.native) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(Self {
            handle,
            active: true,
        })
    }

    fn enable(&self, server_pid: u32) -> io::Result<()> {
        let ids = EventIds {
            filter_in: 1,
            reserved: 0,
            count: 2,
            ids: [5, 6],
        };
        let pids = [std::process::id(), server_pid];
        let mut filters = [
            EVENT_FILTER_DESCRIPTOR {
                Ptr: ptr::from_ref(&ids) as u64,
                Size: size_of::<EventIds>() as u32,
                Type: EVENT_FILTER_TYPE_EVENT_ID,
            },
            EVENT_FILTER_DESCRIPTOR {
                Ptr: pids.as_ptr() as u64,
                Size: size_of::<[u32; 2]>() as u32,
                Type: EVENT_FILTER_TYPE_PID,
            },
        ];
        let parameters = ENABLE_TRACE_PARAMETERS {
            Version: ENABLE_TRACE_PARAMETERS_VERSION_2,
            EnableFilterDesc: filters.as_mut_ptr(),
            FilterDescCount: filters.len() as u32,
            ..Default::default()
        };
        // SAFETY: this session only, exact provider and live filter buffers;
        // synchronous enable with finite timeout. No stack capture or file log.
        let status = unsafe {
            EnableTraceEx2(
                self.handle,
                &RPC_PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_VERBOSE as u8,
                0,
                0,
                2000,
                &parameters,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    }

    fn stop(&mut self) -> io::Result<(u32, u32, u32)> {
        let mut properties = Properties::new();
        // SAFETY: only the successfully created session handle; writable
        // properties buffer with trailing name storage, no existing session by name.
        let status = unsafe {
            ControlTraceW(
                self.handle,
                ptr::null(),
                &mut properties.native,
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        self.active = false;
        Ok((
            properties.native.EventsLost,
            properties.native.RealTimeBuffersLost,
            properties.native.LogBuffersLost,
        ))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.active {
            let _ = self.stop();
        }
    }
}

#[derive(Debug)]
struct Counts {
    client: u32,
    server: u32,
    rejected: u32,
}

fn sample(
    server_pid: u32,
    action: impl FnOnce() -> io::Result<()>,
) -> io::Result<(Counts, io::Result<()>)> {
    CLIENT.store(0, Ordering::Relaxed);
    SERVER.store(0, Ordering::Relaxed);
    REJECTED.store(0, Ordering::Relaxed);
    SERVER_PID.store(server_pid, Ordering::Relaxed);
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos();
    let mut name = wide(&format!("TrivzorM0Rpc-{}-{nonce}", std::process::id()));
    let mut session = Session::open(&name)?;
    let mut logfile = EVENT_TRACE_LOGFILEW {
        LoggerName: name.as_mut_ptr(),
        ..Default::default()
    };
    logfile.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(record);
    // SAFETY: live name and initialized real-time logfile, static callback.
    let consumer = unsafe { OpenTraceW(&mut logfile) };
    if consumer.Value == u64::MAX {
        return Err(io::Error::last_os_error());
    }
    let worker = match thread::Builder::new().spawn(move || {
        // SAFETY: one live processing handle; other inputs intentionally null.
        unsafe { ProcessTrace(&consumer, 1, ptr::null(), ptr::null()) }
    }) {
        Ok(value) => value,
        Err(error) => {
            // SAFETY: processing never began; close the owned consumer.
            unsafe { CloseTrace(consumer) };
            return Err(error);
        }
    };
    let result = session.enable(server_pid).and_then(|()| action());
    // Stop flushes buffered events. Always close/join even when the action fails.
    let stopped = session.stop();
    if stopped.is_err() {
        // SAFETY: cancel our consumer if the controller stop failed.
        unsafe { CloseTrace(consumer) };
    }
    let processed = worker
        .join()
        .map_err(|_| io::Error::other("ETW worker panic"));
    if stopped.is_ok() {
        // SAFETY: processing ended; close the owned consumer exactly once.
        let status = unsafe { CloseTrace(consumer) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
    }
    let loss = stopped?;
    let status = processed?;
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let counts = Counts {
        client: CLIENT.load(Ordering::Relaxed),
        server: SERVER.load(Ordering::Relaxed),
        rejected: REJECTED.load(Ordering::Relaxed),
    };
    println!(
        "ETW loss counters: {loss:?}; client={}, server={}, rejected={}",
        counts.client, counts.server, counts.rejected
    );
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
    let (loopback, result) =
        sample(pid, || read_log_metadata(true)).expect("loopback ETW interval");
    match result {
        Ok(()) => println!("Loopback metadata API completed; not remote origin."),
        Err(error) => println!("Loopback API unavailable: {error}"),
    }
    assert!(
        local.client > 0 || loopback.client > 0,
        "controlled client interface not observed"
    );
    println!("Client method evidence observed; server counts require independent attribution.");
}
