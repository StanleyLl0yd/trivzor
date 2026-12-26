//! Owned real-time ETW interval for explicit samples and fixtures.
use crate::snapshot::wide;
use std::mem::{offset_of, size_of};
#[cfg(any(test, feature = "ci-privacy-probe"))]
use std::thread;
#[cfg(any(test, feature = "ci-privacy-probe"))]
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{io, ptr};
use windows_sys::Win32::Foundation::{
    ERROR_ACTIVE_CONNECTIONS, ERROR_MORE_DATA, ERROR_SUCCESS, ERROR_WMI_INSTANCE_NOT_FOUND,
};
use windows_sys::Win32::System::Diagnostics::Etw::*;
use windows_sys::core::GUID;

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

#[cfg(any(test, feature = "ci-privacy-probe"))]
#[repr(C)]
struct EventIds<const N: usize> {
    filter_in: u8,
    reserved: u8,
    count: u16,
    ids: [u16; N],
}

struct Session {
    handle: CONTROLTRACE_HANDLE,
    // Whether another stop may be attempted, not a coverage indicator.
    active: bool,
}

fn retire_after_stop(status: u32) -> bool {
    matches!(
        status,
        ERROR_SUCCESS | ERROR_MORE_DATA | ERROR_WMI_INSTANCE_NOT_FOUND | ERROR_ACTIVE_CONNECTIONS
    )
}

impl Session {
    #[cfg(any(test, feature = "ci-privacy-probe"))]
    fn open(name: &[u16]) -> io::Result<Self> {
        Self::open_with_guid(name, GUID::default())
    }

    fn open_with_guid(name: &[u16], guid: GUID) -> io::Result<Self> {
        let mut handle = CONTROLTRACE_HANDLE::default();
        let mut properties = Properties::new();
        properties.native.Wnode.Guid = guid;
        // Explicitly request the documented stop-on-hybrid-shutdown mode.
        properties.native.LogFileMode |= EVENT_TRACE_STOP_ON_HYBRID_SHUTDOWN;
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

    #[cfg(any(test, feature = "ci-privacy-probe"))]
    fn enable<const N: usize>(
        &self,
        provider: &GUID,
        event_ids: [u16; N],
        process_ids: Option<&[u32]>,
        keyword: u64,
    ) -> io::Result<()> {
        if !matches!(N, 2 | 4)
            || event_ids
                .iter()
                .enumerate()
                .any(|(index, id)| *id == 0 || event_ids[..index].contains(id))
        {
            return Err(io::Error::other("invalid fixture event ID filter"));
        }
        let ids = EventIds {
            filter_in: 1,
            reserved: 0,
            count: N as u16,
            ids: event_ids,
        };
        let pids = process_ids.unwrap_or(&[]);
        if process_ids.is_some()
            && (!(1..=2).contains(&pids.len())
                || pids
                    .iter()
                    .enumerate()
                    .any(|(index, pid)| *pid == 0 || *pid == 4 || pids[..index].contains(pid)))
        {
            return Err(io::Error::other("invalid fixture PID filter"));
        }
        let mut filters = [
            EVENT_FILTER_DESCRIPTOR {
                Ptr: ptr::from_ref(&ids) as u64,
                Size: size_of::<EventIds<N>>() as u32,
                Type: EVENT_FILTER_TYPE_EVENT_ID,
            },
            EVENT_FILTER_DESCRIPTOR {
                Ptr: pids.as_ptr() as u64,
                Size: std::mem::size_of_val(pids) as u32,
                Type: EVENT_FILTER_TYPE_PID,
            },
        ];
        let parameters = ENABLE_TRACE_PARAMETERS {
            Version: ENABLE_TRACE_PARAMETERS_VERSION_2,
            EnableFilterDesc: filters.as_mut_ptr(),
            FilterDescCount: if process_ids.is_some() { 2 } else { 1 },
            ..Default::default()
        };
        // SAFETY: this session only, exact provider and live filter buffers;
        // synchronous enable with finite timeout. No stack capture or file log.
        let status = unsafe {
            EnableTraceEx2(
                self.handle,
                provider,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_VERBOSE as u8,
                keyword,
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

    #[cfg(any(test, feature = "ci-privacy-probe"))]
    fn stop_after_setup_error(&mut self, error: io::Error) -> io::Error {
        match self.stop() {
            Ok(_) => error,
            Err(stop_error) => io::Error::other(format!(
                "ETW setup failed ({error}); controller stop failed ({stop_error})"
            )),
        }
    }

    fn stop(&mut self) -> io::Result<(u32, u32, u32)> {
        if !self.active {
            return Err(io::Error::other("ETW stop handle retired"));
        }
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
        // ControlTrace may report an error after stopping (MORE_DATA), when
        // already absent, or while stopping. Never reuse that handle. A
        // non-success status still fails the sample; statistics are unknown.
        if retire_after_stop(status) {
            self.active = false;
        }
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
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

#[cfg(any(test, feature = "ci-privacy-probe"))]
fn finish_consumer(
    consumer: PROCESSTRACE_HANDLE,
    worker: thread::JoinHandle<u32>,
    completed: std::sync::mpsc::Receiver<()>,
    stopped: bool,
    drain_budget: Duration,
) -> io::Result<u32> {
    use std::sync::mpsc::RecvTimeoutError;
    use windows_sys::Win32::Foundation::ERROR_CTX_CLOSE_PENDING;

    let timed_out = stopped
        && matches!(
            completed.recv_timeout(drain_budget),
            Err(RecvTimeoutError::Timeout)
        );
    let cancel = !stopped || timed_out;
    let close_status = if cancel {
        // SAFETY: only the OpenTrace handle owned by this interval. A
        // real-time consumer may be closed while ProcessTrace is running.
        Some(unsafe { CloseTrace(consumer) })
    } else {
        None
    };
    // Never detach a worker that may still access callback state. The
    // drain budget triggers cancellation, not a hard native-call deadline.
    let processed = worker
        .join()
        .map_err(|_| io::Error::other("ETW worker panic"));
    let status = close_status.unwrap_or_else(|| {
        // SAFETY: processing has returned; close our consumer exactly once.
        unsafe { CloseTrace(consumer) }
    });
    if status != ERROR_SUCCESS && !(cancel && status == ERROR_CTX_CLOSE_PENDING) {
        eprintln!("ETW interval consumer close failed: Win32={status}");
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let processed = processed?;
    if timed_out {
        eprintln!(
            "ETW interval drain budget exceeded; cancellation close={status}; process={processed}"
        );
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "ETW consumer drain incomplete",
        ));
    }
    Ok(processed)
}

#[cfg(any(test, feature = "ci-privacy-probe"))]
pub(crate) fn interval<const N: usize>(
    provider: &GUID,
    event_ids: [u16; N],
    process_ids: Option<&[u32]>,
    keyword: u64,
    callback: PEVENT_RECORD_CALLBACK,
    action: impl FnOnce() -> io::Result<()>,
) -> io::Result<((u32, u32, u32), io::Result<()>)> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos();
    let session_name = format!("TrivzorM0Etw-{}-{nonce}", std::process::id());
    #[cfg(not(test))]
    println!("Requested transient ETW session: {session_name}");
    let mut name = wide(&session_name);
    let session = Session::open(&name)?;
    consume_interval(session, &mut name, callback, |session| {
        session
            .enable(provider, event_ids, process_ids, keyword)
            .and_then(|()| action())
    })
}

#[cfg(any(test, feature = "ci-privacy-probe"))]
fn consume_interval(
    mut session: Session,
    name: &mut [u16],
    callback: PEVENT_RECORD_CALLBACK,
    action: impl FnOnce(&Session) -> io::Result<()>,
) -> io::Result<((u32, u32, u32), io::Result<()>)> {
    let mut logfile = EVENT_TRACE_LOGFILEW {
        LoggerName: if name.is_empty() {
            ptr::null_mut()
        } else {
            name.as_mut_ptr()
        },
        ..Default::default()
    };
    logfile.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = callback;
    // SAFETY: live NUL-terminated name (or null for the invalid-source
    // fixture), initialized real-time logfile and static callback.
    let consumer = unsafe { OpenTraceW(&mut logfile) };
    if consumer.Value == u64::MAX {
        let error = io::Error::last_os_error();
        return Err(session.stop_after_setup_error(error));
    }
    let (notify, completed) = std::sync::mpsc::sync_channel(1);
    let worker = match thread::Builder::new().spawn(move || {
        // SAFETY: one live processing handle; other inputs intentionally null.
        let status = unsafe { ProcessTrace(&consumer, 1, ptr::null(), ptr::null()) };
        let _ = notify.send(());
        status
    }) {
        Ok(value) => value,
        Err(error) => {
            // SAFETY: processing never began; close the owned consumer.
            let status = unsafe { CloseTrace(consumer) };
            let error = if status == ERROR_SUCCESS {
                error
            } else {
                io::Error::other(format!(
                    "ETW worker start failed ({error}); consumer close failed (Win32={status})"
                ))
            };
            return Err(session.stop_after_setup_error(error));
        }
    };
    // Keep the owned consumer and its callback state alive through cleanup
    // even if the Rust action unwinds. This does not catch aborts or faults.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| action(&session)));
    // Stop flushes buffered events. Always close/join even when the action fails.
    let stopped = session.stop().inspect_err(|error| {
        eprintln!("ETW interval stop failed: Win32={:?}", error.raw_os_error());
    });
    let processed = finish_consumer(
        consumer,
        worker,
        completed,
        stopped.is_ok(),
        Duration::from_secs(5),
    );
    let loss = stopped?;
    let status = processed?;
    if status != 0 {
        eprintln!("ETW interval consumer processing failed: Win32={status}");
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let result = result.map_err(|_| io::Error::other("ETW interval action panicked"))?;
    Ok((loss, result))
}

#[cfg(any(test, feature = "ci-service-fixture"))]
#[repr(C)]
struct QueryProperties {
    native: EVENT_TRACE_PROPERTIES,
    name: [u16; 1024],
    file: [u16; 1024],
}

#[cfg(any(test, feature = "ci-service-fixture"))]
impl QueryProperties {
    fn new() -> Self {
        let mut value = Self {
            native: EVENT_TRACE_PROPERTIES::default(),
            name: [0; 1024],
            file: [0; 1024],
        };
        value.native.Wnode.BufferSize = size_of::<Self>() as u32;
        value.native.LoggerNameOffset = offset_of!(Self, name) as u32;
        value.native.LogFileNameOffset = offset_of!(Self, file) as u32;
        value
    }
}

#[cfg(feature = "ci-service-fixture")]
pub(crate) enum EmptyTraceOutcome {
    Verified,
    QueryDenied,
    StartDenied,
    Failed,
}

#[cfg(feature = "ci-service-fixture")]
fn service_receipt(
    file: &mut std::fs::File,
    generation: u128,
    handle: u64,
    stopped: bool,
) -> io::Result<()> {
    use std::io::{Read, Seek, SeekFrom, Write};

    if generation == 0 || handle == 0 || handle == u64::MAX || file.metadata()?.len() != 32 {
        return Err(io::Error::other("invalid fixture receipt identity"));
    }
    let record = |finished: bool| {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(if finished { b"TRZETW02" } else { b"TRZETW01" });
        bytes[8..24].copy_from_slice(&generation.to_be_bytes());
        bytes[24..].copy_from_slice(&handle.to_le_bytes());
        bytes
    };
    file.seek(SeekFrom::Start(0))?;
    let mut previous = [0; 32];
    file.read_exact(&mut previous)?;
    if previous != if stopped { record(false) } else { [0; 32] } {
        return Err(io::Error::other("unexpected protected receipt transition"));
    }
    let expected = record(stopped);
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&expected)?;
    file.sync_all()?;
    file.seek(SeekFrom::Start(0))?;
    let mut actual = [0; 32];
    file.read_exact(&mut actual)?;
    if actual != expected || file.metadata()?.len() != 32 {
        return Err(io::Error::other("protected receipt readback mismatch"));
    }
    Ok(())
}

#[cfg(feature = "ci-service-fixture")]
pub(crate) fn service_empty_trace(nonce: &str, file: &mut std::fs::File) -> EmptyTraceOutcome {
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_WMI_INSTANCE_NOT_FOUND};

    let Ok(generation) = u128::from_str_radix(nonce, 16) else {
        return EmptyTraceOutcome::Failed;
    };
    if generation == 0 || nonce.len() != 32 {
        return EmptyTraceOutcome::Failed;
    }
    let guid = GUID::from_u128(generation);
    let name = wide(&format!("TrivzorM0ServiceEtw-{nonce}"));
    let query = || -> io::Result<Option<u64>> {
        let mut properties = QueryProperties::new();
        // SAFETY: fixed fixture prefix and validated nonce, initialized query
        // buffer. Query never starts, stops or changes any trace.
        let status = unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE::default(),
                name.as_ptr(),
                &mut properties.native,
                EVENT_TRACE_CONTROL_QUERY,
            )
        };
        if status == ERROR_WMI_INSTANCE_NOT_FOUND {
            return Ok(None);
        }
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        // SAFETY: successful query returns the session handle in HistoricalContext.
        let handle = unsafe { properties.native.Wnode.Anonymous1.HistoricalContext };
        let no_file = properties.native.LogFileNameOffset == 0
            || (properties.native.LogFileNameOffset as usize == offset_of!(QueryProperties, file)
                && properties.file[0] == 0);
        if handle == 0
            || handle == u64::MAX
            || properties.native.LoggerNameOffset as usize != offset_of!(QueryProperties, name)
            || !properties.name.starts_with(&name)
            || properties.native.Wnode.Guid.data1 != guid.data1
            || properties.native.Wnode.Guid.data2 != guid.data2
            || properties.native.Wnode.Guid.data3 != guid.data3
            || properties.native.Wnode.Guid.data4 != guid.data4
            || !no_file
            || properties.native.LogFileMode
                != EVENT_TRACE_REAL_TIME_MODE
                    | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING
                    | EVENT_TRACE_STOP_ON_HYBRID_SHUTDOWN
        {
            return Err(io::Error::other("unexpected empty trace properties"));
        }
        Ok(Some(handle))
    };
    match query() {
        Ok(None) => {}
        Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
            return EmptyTraceOutcome::QueryDenied;
        }
        _ => return EmptyTraceOutcome::Failed,
    }
    let mut owned = match Session::open_with_guid(&name, guid) {
        Ok(owned) => owned,
        Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
            return EmptyTraceOutcome::StartDenied;
        }
        Err(_) => return EmptyTraceOutcome::Failed,
    };
    let handle = owned.handle.Value;
    let matched = matches!(query(), Ok(Some(value)) if value == handle);
    let recorded = matched && service_receipt(file, generation, handle, false).is_ok();
    let revalidated = recorded && matches!(query(), Ok(Some(value)) if value == handle);
    // Stop only the actual StartTrace handle still owned in this process,
    // never from the receipt, queried handle or name. No provider enabled.
    let stopped = owned.stop().is_ok();
    if revalidated
        && stopped
        && matches!(query(), Ok(None))
        && service_receipt(file, generation, handle, true).is_ok()
    {
        EmptyTraceOutcome::Verified
    } else {
        EmptyTraceOutcome::Failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_PRIVILEGE_NOT_HELD, ERROR_WMI_INSTANCE_NOT_FOUND, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::{
        CheckTokenMembership, CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE,
        SECURITY_MAX_SID_SIZE, SID_AND_ATTRIBUTES, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
        TOKEN_QUERY, WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid,
        WinBuiltinPerfLoggingUsersSid, WinLocalServiceSid, WinLocalSystemSid, WinNetworkServiceSid,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken,
        PROCESS_INFORMATION, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
    };

    const FIXTURE_NAME: &str = "Trivzor-M0-Hosted-OwnershipFixture";
    const FIXTURE_GUID: GUID = GUID::from_u128(0x513f423e_5daa_4358_ae31_ac8c3d6b7a82);
    const WRONG_GUID: GUID = GUID::from_u128(0x83a70bc8_7bc8_4b41_8a6e_345807b5d424);

    #[test]
    fn terminal_stop_status_retires_handle_without_accepting_error() {
        for status in [
            ERROR_SUCCESS,
            ERROR_MORE_DATA,
            ERROR_WMI_INSTANCE_NOT_FOUND,
            ERROR_ACTIVE_CONNECTIONS,
        ] {
            assert!(retire_after_stop(status));
        }
        for status in [
            ERROR_ACCESS_DENIED,
            windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER,
            u32::MAX,
        ] {
            assert!(!retire_after_stop(status));
        }
        let mut retired = Session {
            handle: CONTROLTRACE_HANDLE::default(),
            active: false,
        };
        assert_eq!(
            retired.stop().unwrap_err().to_string(),
            "ETW stop handle retired"
        );
    }

    fn hosted_guard() {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        assert_eq!(
            std::env::var("RUNNER_ENVIRONMENT").as_deref(),
            Ok("github-hosted")
        );
        assert_eq!(
            std::env::var("TRIVZOR_CI_ETW_OWNERSHIP").as_deref(),
            Ok("1")
        );
    }

    fn same_guid(left: &GUID, right: &GUID) -> bool {
        left.data1 == right.data1
            && left.data2 == right.data2
            && left.data3 == right.data3
            && left.data4 == right.data4
    }

    // Test-only fixed fixture name. Never enumerate or stop arbitrary
    // sessions, never accept a name or GUID from external input.
    fn query_owned(guid: &GUID) -> io::Result<Option<CONTROLTRACE_HANDLE>> {
        let name = wide(FIXTURE_NAME);
        let mut properties = QueryProperties::new();
        // SAFETY: local query of the fixed fixture name, initialized output
        // buffer with documented maximum logger and file name storage.
        // This call cannot stop or update a session.
        let status = unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE::default(),
                name.as_ptr(),
                &mut properties.native,
                EVENT_TRACE_CONTROL_QUERY,
            )
        };
        if status == ERROR_WMI_INSTANCE_NOT_FOUND {
            return Ok(None);
        }
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let guid_matches = same_guid(&properties.native.Wnode.Guid, guid);
        let name_matches = properties.native.LoggerNameOffset as usize
            == offset_of!(QueryProperties, name)
            && properties.name.starts_with(&name);
        // An allocated output filename slot is not evidence of a file log.
        // Accept only no offset or an exact checked empty UTF-16 filename.
        let no_file = properties.native.LogFileNameOffset == 0
            || (properties.native.LogFileNameOffset as usize == offset_of!(QueryProperties, file)
                && properties.file[0] == 0);
        let mode = properties.native.LogFileMode;
        if !guid_matches
            || !name_matches
            || !no_file
            || mode
                != EVENT_TRACE_REAL_TIME_MODE
                    | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING
                    | EVENT_TRACE_STOP_ON_HYBRID_SHUTDOWN
        {
            return Err(io::Error::other(format!(
                "fixture query mismatch: guid={guid_matches}, name={name_matches}, no_file={no_file}, mode={mode:#x}; no stop authorized"
            )));
        }
        // SAFETY: successful documented WNODE_HEADER query returns the
        // session handle in HistoricalContext. No pointer is dereferenced.
        let value = unsafe { properties.native.Wnode.Anonymous1.HistoricalContext };
        if value == 0 || value == u64::MAX {
            return Err(io::Error::other("invalid queried fixture session handle"));
        }
        Ok(Some(CONTROLTRACE_HANDLE { Value: value }))
    }

    fn wait_child(child: &mut Child) -> io::Result<ExitStatus> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Ok(status),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
                _ => {
                    // Only the child this test just spawned. No PID lookup,
                    // no other process, no provider enabled by the child.
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(io::Error::other(
                        "owned fixture child did not exit normally",
                    ));
                }
            }
        }
    }

    struct OwnedChild(Child);

    impl Drop for OwnedChild {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    // Only the disposable fixture, no event header or payload access.
    unsafe extern "system" fn discard_record(_: *mut EVENT_RECORD) {}

    #[test]
    #[ignore = "consumer child of owned hosted ETW lifecycle fixture only"]
    fn owned_consumer_child() {
        hosted_guard();
        assert_eq!(
            std::env::var("TRIVZOR_CI_ETW_CONSUMER_CHILD").as_deref(),
            Ok("1")
        );
        let mut gate = [0];
        std::io::stdin().read_exact(&mut gate).expect("parent gate");
        assert_eq!(gate, [1]);
        let mut name = wide(FIXTURE_NAME);
        let mut logfile = EVENT_TRACE_LOGFILEW {
            LoggerName: name.as_mut_ptr(),
            ..Default::default()
        };
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(discard_record);
        // SAFETY: parent-created fixture, live name and initialized logfile.
        let consumer = unsafe { OpenTraceW(&mut logfile) };
        assert_ne!(consumer.Value, u64::MAX, "owned consumer open");
        {
            let mut receipt = std::io::stderr().lock();
            receipt.write_all(&[0xa1]).expect("consumer receipt");
            receipt.flush().expect("consumer receipt flush");
        }
        if std::env::var("TRIVZOR_CI_ETW_CONSUMER_CANCEL").as_deref() == Ok("1") {
            // The parent owns the controller and retains its existing watchdog.
            // Wait until the parent has enabled and revalidated the controller.
            std::io::stdin().read_exact(&mut gate).expect("cancel gate");
            assert_eq!(gate, [2]);
            let (notify, completed) = mpsc::sync_channel(1);
            let worker = thread::spawn(move || {
                // SAFETY: own live consumer; discard-only callback.
                let status = unsafe { ProcessTrace(&consumer, 1, ptr::null(), ptr::null()) };
                let _ = notify.send(());
                status
            });
            let started = Instant::now();
            let error = finish_consumer(
                consumer,
                worker,
                completed,
                true,
                Duration::from_millis(200),
            )
            .expect_err("live controller must not produce a complete drain");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(started.elapsed() <= Duration::from_secs(5));
        } else {
            // SAFETY: owned live processing handle, no payload callback.
            let processed = unsafe { ProcessTrace(&consumer, 1, ptr::null(), ptr::null()) };
            // SAFETY: processing ended; close the owned consumer once.
            let closed = unsafe { CloseTrace(consumer) };
            assert_eq!(processed, 0);
            assert_eq!(closed, 0);
        }
    }

    #[test]
    #[ignore = "disposable hosted ETW active-consumer lifecycle fixture only"]
    fn native_owned_trace_consumer_lifecycle() {
        hosted_guard();
        owned_trace_consumer_cleanup(false, false);
        owned_trace_consumer_cleanup(true, false);
        owned_trace_consumer_cleanup(false, true);
        owned_trace_action_failure(false);
        owned_trace_action_failure(true);
        owned_trace_setup_failure();
    }

    fn owned_trace_setup_failure() {
        use windows_sys::Win32::Foundation::{
            ERROR_ALREADY_EXISTS, ERROR_BAD_PATHNAME, ERROR_INVALID_NAME, ERROR_INVALID_PARAMETER,
        };

        assert!(
            query_owned(&FIXTURE_GUID)
                .expect("read-only preflight")
                .is_none(),
            "fixture already exists; no takeover"
        );
        let name = wide(FIXTURE_NAME);
        let session = Session::open_with_guid(&name, FIXTURE_GUID).expect("own empty controller");
        let created = session.handle.Value;
        assert_eq!(
            query_owned(&FIXTURE_GUID)
                .expect("own identity")
                .map(|h| h.Value),
            Some(created)
        );
        let Err(collision) = Session::open_with_guid(&name, WRONG_GUID) else {
            panic!("existing fixture name must reject a second controller");
        };
        assert_eq!(collision.raw_os_error(), Some(ERROR_ALREADY_EXISTS as i32));
        assert_eq!(
            query_owned(&FIXTURE_GUID)
                .expect("identity after collision")
                .map(|h| h.Value),
            Some(created)
        );
        // No logger and no file: force a documented native OpenTrace failure.
        // No provider is enabled, and no action or consumer should run.
        let error = consume_interval(session, &mut [], Some(discard_record), |_| {
            panic!("invalid consumer source must reject before action");
        })
        .expect_err("native consumer setup must fail");
        assert!(
            query_owned(&FIXTURE_GUID)
                .expect("independent postflight")
                .is_none(),
            "owned empty controller still present"
        );
        assert!(
            error.raw_os_error().is_some_and(|code| {
                code == ERROR_BAD_PATHNAME as i32
                    || code == ERROR_INVALID_NAME as i32
                    || code == ERROR_INVALID_PARAMETER as i32
            }),
            "expected original native setup error after cleanup: {error}"
        );
        println!(
            "Owned empty ETW setup: collision rejected, native consumer failure, absence verified"
        );
    }

    fn owned_trace_action_failure(panic_action: bool) {
        assert!(
            query_owned(&FIXTURE_GUID)
                .expect("read-only preflight")
                .is_none(),
            "fixture already exists; no takeover"
        );
        let scope = crate::dxgi_manifest::scope().expect("validated lifecycle descriptors");
        let ids = scope.descriptors.map(|item| item.Id);
        let mut name = wide(FIXTURE_NAME);
        let session = Session::open_with_guid(&name, FIXTURE_GUID).expect("own controller");
        let created = session.handle.Value;
        let outcome = consume_interval(session, &mut name, Some(discard_record), |session| {
            if query_owned(&FIXTURE_GUID)?.map(|h| h.Value) != Some(created) {
                return Err(io::Error::other("fixture controller identity mismatch"));
            }
            session.enable(
                &crate::dxgi_manifest::DXGKRNL,
                ids,
                Some(&[std::process::id()]),
                scope.keyword(),
            )?;
            thread::sleep(Duration::from_millis(100));
            assert!(!panic_action, "synthetic owned ETW action panic");
            Err(io::Error::other("synthetic owned ETW action error"))
        });
        assert!(
            query_owned(&FIXTURE_GUID)
                .expect("independent postflight")
                .is_none(),
            "owned session still present"
        );
        if panic_action {
            assert_eq!(
                outcome.expect_err("panic must reject interval").to_string(),
                "ETW interval action panicked"
            );
        } else {
            let (loss, result) = outcome.expect("owned cleanup completed");
            assert_eq!(loss, (0, 0, 0));
            assert_eq!(
                result.expect_err("action must fail").to_string(),
                "synthetic owned ETW action error"
            );
        }
        println!(
            "Owned ETW action failure cleanup: panic={panic_action}; interval rejected; consumer joined; absence verified"
        );
    }

    fn owned_trace_consumer_cleanup(abrupt: bool, cancel: bool) {
        assert!(
            query_owned(&FIXTURE_GUID)
                .expect("read-only preflight")
                .is_none(),
            "fixture already exists; no takeover"
        );
        let scope = crate::dxgi_manifest::scope().expect("validated lifecycle descriptors");
        let ids = scope.descriptors.map(|item| item.Id);
        let mut owned =
            Session::open_with_guid(&wide(FIXTURE_NAME), FIXTURE_GUID).expect("own controller");
        let created = owned.handle.Value;
        assert_eq!(
            query_owned(&FIXTURE_GUID)
                .expect("query owned session")
                .map(|h| h.Value),
            Some(created)
        );
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "etw_probe::tests::owned_consumer_child",
                "--ignored",
                "--nocapture",
            ])
            .env("TRIVZOR_CI_ETW_CONSUMER_CHILD", "1")
            .env(
                "TRIVZOR_CI_ETW_CONSUMER_CANCEL",
                if cancel { "1" } else { "0" },
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn owned consumer");
        let mut child = OwnedChild(child);
        let mut receipt = child.0.stderr.take().expect("owned receipt pipe");
        let (send, receive) = mpsc::sync_channel(1);
        let reader = thread::Builder::new()
            .spawn(move || {
                let mut byte = [0];
                let result = receipt.read_exact(&mut byte).map(|()| byte[0]);
                let _ = send.send(result);
                // Drain only the owned child pipe to EOF; retain no diagnostics.
                let _ = std::io::copy(&mut receipt, &mut std::io::sink());
            })
            .expect("owned receipt reader");
        let result = (|| -> io::Result<Duration> {
            let mut input = child
                .0
                .stdin
                .take()
                .ok_or_else(|| io::Error::other("missing gate"))?;
            input.write_all(&[1])?;
            if receive
                .recv_timeout(Duration::from_secs(5))
                .map_err(io::Error::other)??
                != 0xa1
            {
                return Err(io::Error::other("invalid consumer receipt"));
            }
            if child.0.try_wait()?.is_some() {
                return Err(io::Error::other("consumer exited before enable"));
            }
            owned.enable(&crate::dxgi_manifest::DXGKRNL, ids, None, scope.keyword())?;
            if child.0.try_wait()?.is_some() {
                return Err(io::Error::other("consumer exited before lifecycle control"));
            }
            if abrupt {
                // Only the process created by this fixture; never a supplied PID.
                child.0.kill()?;
                let exited = wait_child(&mut child.0)?;
                if exited.success() {
                    return Err(io::Error::other("consumer did not terminate abnormally"));
                }
            } else if cancel {
                if query_owned(&FIXTURE_GUID)?.map(|h| h.Value) != Some(created) {
                    return Err(io::Error::other("cancel controller identity mismatch"));
                }
                // The child must return before the parent stops the controller.
                let started = Instant::now();
                input.write_all(&[2])?;
                if !wait_child(&mut child.0)?.success() {
                    return Err(io::Error::other("consumer cancellation incomplete"));
                }
                if started.elapsed() > Duration::from_secs(5) {
                    return Err(io::Error::other("consumer cancellation exceeded budget"));
                }
                println!(
                    "Owned consumer drain timeout cancellation returned; elapsed_ms={}; no coverage accepted",
                    started.elapsed().as_millis()
                );
            }
            if query_owned(&FIXTURE_GUID)?.map(|h| h.Value) != Some(created)
                || query_owned(&WRONG_GUID).is_ok()
                || query_owned(&FIXTURE_GUID)?.map(|h| h.Value) != Some(created)
            {
                return Err(io::Error::other("owned controller identity check failed"));
            }
            if !abrupt && !cancel && child.0.try_wait()?.is_some() {
                return Err(io::Error::other("consumer exited before normal stop"));
            }
            let started = Instant::now();
            let loss = owned.stop()?;
            let elapsed = started.elapsed();
            if !abrupt && !cancel {
                let drain_started = Instant::now();
                let exited = wait_child(&mut child.0)?;
                if !exited.success() || loss != (0, 0, 0) {
                    return Err(io::Error::other("normal consumer drain incomplete"));
                }
                println!(
                    "Owned active consumer returned normally; drain_ms={}; loss={loss:?}",
                    drain_started.elapsed().as_millis()
                );
            }
            if query_owned(&FIXTURE_GUID)?.is_some() {
                return Err(io::Error::other("owned session still present"));
            }
            Ok(elapsed)
        })();
        drop(child);
        reader.join().expect("owned receipt reader");
        let elapsed = result.expect("active provider consumer lifecycle cleanup");
        assert!(
            elapsed <= Duration::from_secs(5),
            "native stop exceeded observation budget"
        );
        println!(
            "Owned active DXGI controller stopped; abrupt={abrupt}; cancel={cancel}; wrong identity rejected; absence verified; stop_ms={}; measured bound only",
            elapsed.as_millis()
        );
    }

    #[test]
    #[ignore = "controller child of disposable hosted ETW fixture only"]
    fn active_controller_child() {
        hosted_guard();
        assert_eq!(
            std::env::var("TRIVZOR_CI_ETW_CONTROLLER_CHILD").as_deref(),
            Ok("1")
        );
        let scope = crate::dxgi_manifest::scope().expect("validated lifecycle descriptors");
        let ids = scope.descriptors.map(|item| item.Id);
        let mut gate = [0];
        let mut input = std::io::stdin().lock();
        input.read_exact(&mut gate).expect("creation gate");
        assert_eq!(gate, [1]);
        let mut owned =
            Session::open_with_guid(&wide(FIXTURE_NAME), FIXTURE_GUID).expect("own controller");
        let mut receipt = std::io::stderr().lock();
        receipt
            .write_all(&owned.handle.Value.to_le_bytes())
            .expect("controller handle receipt");
        receipt.flush().expect("flush handle receipt");
        // Parent must validate the exact handle before enabling any provider.
        if input.read_exact(&mut gate).is_ok() {
            assert_eq!(gate, [2]);
            owned
                .enable(&crate::dxgi_manifest::DXGKRNL, ids, None, scope.keyword())
                .expect("enable owned provider");
            receipt.write_all(&[0xa2]).expect("provider receipt");
            receipt.flush().expect("flush provider receipt");
            // EOF on a failed parent protocol permits normal cleanup.
            let _ = input.read_exact(&mut gate);
        }
        owned.stop().expect("orderly child cleanup");
    }

    fn exact_fixture_handle(created: u64) -> io::Result<CONTROLTRACE_HANDLE> {
        let handle = query_owned(&FIXTURE_GUID)?
            .filter(|handle| handle.Value == created)
            .ok_or_else(|| io::Error::other("owned fixture handle mismatch"))?;
        if query_owned(&WRONG_GUID).is_ok()
            || query_owned(&FIXTURE_GUID)?.map(|h| h.Value) != Some(created)
        {
            return Err(io::Error::other("owned fixture identity mismatch"));
        }
        Ok(handle)
    }

    #[test]
    #[ignore = "disposable hosted ETW active-controller death fixture only"]
    fn native_owned_trace_cleanup_after_controller_death() {
        hosted_guard();
        assert!(
            query_owned(&FIXTURE_GUID)
                .expect("read-only preflight")
                .is_none(),
            "fixture already exists; no takeover"
        );
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "etw_probe::tests::active_controller_child",
                "--ignored",
                "--nocapture",
            ])
            .env("TRIVZOR_CI_ETW_CONTROLLER_CHILD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn owned controller");
        let mut child = OwnedChild(child);
        let mut input = child.0.stdin.take().expect("controller gate pipe");
        let mut receipt = child.0.stderr.take().expect("controller receipt pipe");
        let (send, receive) = mpsc::sync_channel(2);
        let reader = thread::Builder::new()
            .spawn(move || {
                let mut handle = [0; 8];
                let result = receipt
                    .read_exact(&mut handle)
                    .map(|()| u64::from_le_bytes(handle));
                if send.send(result).is_ok() {
                    let mut ack = [0];
                    let result = receipt.read_exact(&mut ack).map(|()| u64::from(ack[0]));
                    let _ = send.send(result);
                }
            })
            .expect("controller receipt reader");
        let mut created = None;
        let result = (|| -> io::Result<()> {
            input.write_all(&[1])?;
            let handle = receive
                .recv_timeout(Duration::from_secs(5))
                .map_err(io::Error::other)??;
            if child.0.try_wait()?.is_some() {
                return Err(io::Error::other(
                    "controller exited before ownership validation",
                ));
            }
            exact_fixture_handle(handle)?;
            created = Some(handle);
            input.write_all(&[2])?;
            if receive
                .recv_timeout(Duration::from_secs(5))
                .map_err(io::Error::other)??
                != 0xa2
            {
                return Err(io::Error::other("invalid provider receipt"));
            }
            if child.0.try_wait()?.is_some() {
                return Err(io::Error::other("controller exited before death control"));
            }
            exact_fixture_handle(handle)?;
            // Terminate only the directly spawned fixture, never a supplied PID.
            child.0.kill()?;
            if wait_child(&mut child.0)?.success() {
                return Err(io::Error::other("controller did not terminate abnormally"));
            }
            Ok(())
        })();
        drop(input);
        // EOF allows orderly stop on protocol failure; only an owned child may
        // be terminated if it fails to exit. Recovery still needs its receipt.
        let exited = wait_child(&mut child.0);
        drop(child);
        reader.join().expect("controller receipt reader");
        let cleanup = (|| -> io::Result<Option<Duration>> {
            if exited.is_err() {
                return Err(io::Error::other(
                    "controller exit unconfirmed; no stop authorized",
                ));
            }
            let Some(handle) = created else {
                if query_owned(&FIXTURE_GUID)?.is_some() {
                    return Err(io::Error::other("unverified fixture; no stop authorized"));
                }
                return Ok(None);
            };
            // Do not recover from a name/GUID alone. Stop only the exact
            // independently validated receipt after the owned child exited.
            if query_owned(&FIXTURE_GUID)?.is_none() {
                return Ok(None);
            }
            let mut owned = Session {
                handle: exact_fixture_handle(handle)?,
                active: true,
            };
            let started = Instant::now();
            let _loss = owned.stop()?;
            let elapsed = started.elapsed();
            if query_owned(&FIXTURE_GUID)?.is_some() {
                return Err(io::Error::other("owned session still present"));
            }
            Ok(Some(elapsed))
        })();
        result.expect("owned active controller death protocol");
        assert!(!exited.expect("owned controller exit").success());
        let elapsed = cleanup
            .expect("owned active controller death cleanup")
            .expect("active session survived controller death");
        assert!(
            elapsed <= Duration::from_secs(5),
            "native recovery stop exceeded observation budget"
        );
        println!(
            "Owned active DXGI controller died; exact receipt and identity revalidated; owned session stopped; absence verified; stop_ms={}; measured bound only",
            elapsed.as_millis()
        );
    }

    // The following record and path are disposable CI fixtures, not a
    // production journal or an authorization source. An independent live
    // witness must supply the actual StartTrace receipt to recovery.
    const RECEIPT_MAGIC: [u8; 8] = *b"TVZETW01";

    fn receipt_directory() -> io::Result<std::path::PathBuf> {
        let exe = std::env::current_exe()?;
        let parent = exe
            .parent()
            .ok_or_else(|| io::Error::other("missing fixture executable directory"))?;
        Ok(parent.join("trivzor-owned-etw-receipt"))
    }

    fn receipt_path() -> io::Result<std::path::PathBuf> {
        Ok(receipt_directory()?.join("receipt.bin"))
    }

    struct ReceiptDirectory {
        path: std::path::PathBuf,
        removed: bool,
    }

    impl ReceiptDirectory {
        fn create() -> io::Result<Self> {
            let path = receipt_directory()?;
            std::fs::create_dir(&path)?;
            Ok(Self {
                path,
                removed: false,
            })
        }

        fn remove(mut self) -> io::Result<()> {
            std::fs::remove_file(self.path.join("receipt.bin"))?;
            std::fs::remove_dir(&self.path)?;
            self.removed = true;
            Ok(())
        }
    }

    impl Drop for ReceiptDirectory {
        fn drop(&mut self) {
            if !self.removed {
                let _ = std::fs::remove_file(self.path.join("receipt.bin"));
                let _ = std::fs::remove_dir(&self.path);
            }
        }
    }

    fn receipt_bytes(handle: u64) -> [u8; 16] {
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&RECEIPT_MAGIC);
        bytes[8..].copy_from_slice(&handle.to_le_bytes());
        bytes
    }

    fn validate_receipt(bytes: &[u8], expected: u64) -> io::Result<()> {
        if expected == 0 || expected == u64::MAX || bytes != receipt_bytes(expected) {
            return Err(io::Error::other("invalid owned fixture receipt"));
        }
        Ok(())
    }

    fn read_receipt(expected: u64) -> io::Result<()> {
        let mut file = std::fs::File::open(receipt_path()?)?;
        let mut bytes = [0; 16];
        file.read_exact(&mut bytes)?;
        if file.read(&mut [0])? != 0 {
            return Err(io::Error::other("oversized owned fixture receipt"));
        }
        validate_receipt(&bytes, expected)
    }

    #[test]
    fn durable_receipt_requires_exact_independent_witness() {
        let record = receipt_bytes(123);
        assert!(validate_receipt(&record, 123).is_ok());
        assert!(validate_receipt(&record, 124).is_err());
        assert!(validate_receipt(&record[..15], 123).is_err());
        assert!(validate_receipt(&receipt_bytes(0), 0).is_err());
        assert!(validate_receipt(&receipt_bytes(u64::MAX), u64::MAX).is_err());
        let mut bad = record;
        bad[0] ^= 1;
        assert!(validate_receipt(&bad, 123).is_err());
    }

    #[test]
    #[ignore = "supervisor child of disposable hosted ETW receipt fixture only"]
    fn receipt_supervisor_child() {
        hosted_guard();
        assert_eq!(
            std::env::var("TRIVZOR_CI_ETW_RECEIPT_SUPERVISOR").as_deref(),
            Ok("1")
        );
        let mut input = std::io::stdin().lock();
        let mut bytes = [0; 8];
        input
            .read_exact(&mut bytes)
            .expect("actual controller receipt");
        let handle = u64::from_le_bytes(bytes);
        exact_fixture_handle(handle).expect("supervisor validates owned trace");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(receipt_path().expect("fixed fixture path"))
            .expect("create only owned receipt");
        file.write_all(&receipt_bytes(handle))
            .expect("write bounded receipt");
        file.sync_all().expect("flush owned receipt");
        drop(file);
        {
            let mut receipt = std::io::stderr().lock();
            receipt.write_all(&[0xa4]).expect("durable receipt ack");
            receipt.flush().expect("flush receipt ack");
        }
        let mut gate = [0];
        let _ = input.read_exact(&mut gate);
    }

    #[test]
    #[ignore = "recovery child of disposable hosted ETW receipt fixture only"]
    fn receipt_recovery_child() {
        hosted_guard();
        assert_eq!(
            std::env::var("TRIVZOR_CI_ETW_RECEIPT_RECOVERY").as_deref(),
            Ok("1")
        );
        let mut bytes = [0; 8];
        std::io::stdin()
            .read_exact(&mut bytes)
            .expect("independent witness");
        let handle = u64::from_le_bytes(bytes);
        read_receipt(handle).expect("exact persisted receipt");
        let mut owned = Session {
            handle: exact_fixture_handle(handle).expect("exact live fixture identity"),
            active: true,
        };
        owned.stop().expect("stop verified owned fixture");
        assert!(
            query_owned(&FIXTURE_GUID)
                .expect("independent post-stop query")
                .is_none()
        );
    }

    fn persist_supervised_receipt(
        handle: u64,
        activate: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let child = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "etw_probe::tests::receipt_supervisor_child",
                "--ignored",
                "--nocapture",
            ])
            .env("TRIVZOR_CI_ETW_RECEIPT_SUPERVISOR", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut child = OwnedChild(child);
        let mut input = child.0.stdin.take().expect("supervisor gate");
        let mut receipt = child.0.stderr.take().expect("supervisor receipt");
        let (send, receive) = mpsc::sync_channel(1);
        let reader = thread::Builder::new().spawn(move || {
            let mut ack = [0];
            let result = receipt.read_exact(&mut ack).map(|()| ack[0]);
            let _ = send.send(result);
        })?;
        let result = (|| -> io::Result<()> {
            input.write_all(&handle.to_le_bytes())?;
            if receive
                .recv_timeout(Duration::from_secs(5))
                .map_err(io::Error::other)??
                != 0xa4
            {
                return Err(io::Error::other("invalid supervisor receipt"));
            }
            if child.0.try_wait()?.is_some() {
                return Err(io::Error::other("supervisor exited before death control"));
            }
            read_receipt(handle)?;
            exact_fixture_handle(handle)?;
            // No provider can be enabled before the receipt is flushed.
            activate()?;
            if child.0.try_wait()?.is_some() {
                return Err(io::Error::other("supervisor exited during activation"));
            }
            exact_fixture_handle(handle)?;
            child.0.kill()?;
            if wait_child(&mut child.0)?.success() {
                return Err(io::Error::other("supervisor did not die abnormally"));
            }
            Ok(())
        })();
        drop(input);
        drop(child);
        reader
            .join()
            .map_err(|_| io::Error::other("supervisor receipt reader panicked"))?;
        result
    }

    fn recover_in_fresh_process(handle: u64) -> io::Result<Duration> {
        let child = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "etw_probe::tests::receipt_recovery_child",
                "--ignored",
                "--nocapture",
            ])
            .env("TRIVZOR_CI_ETW_RECEIPT_RECOVERY", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut child = OwnedChild(child);
        let mut input = child.0.stdin.take().expect("recovery witness pipe");
        let started = Instant::now();
        input.write_all(&handle.to_le_bytes())?;
        drop(input);
        if !wait_child(&mut child.0)?.success() {
            return Err(io::Error::other("fresh receipt recovery failed"));
        }
        if query_owned(&FIXTURE_GUID)?.is_some() {
            return Err(io::Error::other(
                "owned fixture still present after recovery",
            ));
        }
        Ok(started.elapsed())
    }

    #[test]
    #[ignore = "disposable hosted ETW durable receipt fixture only"]
    fn native_owned_trace_receipt_recovery() {
        hosted_guard();
        assert!(
            query_owned(&FIXTURE_GUID)
                .expect("read-only preflight")
                .is_none(),
            "fixture already exists; no takeover"
        );
        let directory = ReceiptDirectory::create().expect("new owned fixture directory");
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "etw_probe::tests::active_controller_child",
                "--ignored",
                "--nocapture",
            ])
            .env("TRIVZOR_CI_ETW_CONTROLLER_CHILD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn owned controller");
        let mut child = OwnedChild(child);
        let mut input = child.0.stdin.take().expect("controller gate");
        let mut receipt = child.0.stderr.take().expect("controller receipt");
        let (send, receive) = mpsc::sync_channel(2);
        let reader = thread::Builder::new()
            .spawn(move || {
                let mut handle = [0; 8];
                let result = receipt
                    .read_exact(&mut handle)
                    .map(|()| u64::from_le_bytes(handle));
                if send.send(result).is_ok() {
                    let mut ack = [0];
                    let result = receipt.read_exact(&mut ack).map(|()| u64::from(ack[0]));
                    let _ = send.send(result);
                }
            })
            .expect("controller receipt reader");
        let mut created = None;
        let result = (|| -> io::Result<Duration> {
            input.write_all(&[1])?;
            let handle = receive
                .recv_timeout(Duration::from_secs(5))
                .map_err(io::Error::other)??;
            if child.0.try_wait()?.is_some() {
                return Err(io::Error::other("controller exited before validation"));
            }
            exact_fixture_handle(handle)?;
            created = Some(handle);
            persist_supervised_receipt(handle, || {
                input.write_all(&[2])?;
                if receive
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(io::Error::other)??
                    != 0xa2
                {
                    return Err(io::Error::other("invalid active controller receipt"));
                }
                if child.0.try_wait()?.is_some() {
                    return Err(io::Error::other("controller exited during activation"));
                }
                exact_fixture_handle(handle)?;
                Ok(())
            })?;
            if child.0.try_wait()?.is_some() {
                return Err(io::Error::other("controller exited before death control"));
            }
            exact_fixture_handle(handle)?;
            child.0.kill()?;
            if wait_child(&mut child.0)?.success() {
                return Err(io::Error::other("controller did not die abnormally"));
            }
            // Both the receipt writer and the controller have now died.
            // The test oracle retains an independent witness for safety.
            exact_fixture_handle(handle)?;
            read_receipt(handle)?;
            let mut bad = receipt_bytes(handle);
            bad[0] ^= 1;
            std::fs::write(receipt_path()?, bad)?;
            if read_receipt(handle).is_ok() {
                return Err(io::Error::other("corrupt receipt accepted"));
            }
            std::fs::write(receipt_path()?, &bad[..15])?;
            if read_receipt(handle).is_ok() {
                return Err(io::Error::other("truncated receipt accepted"));
            }
            std::fs::write(receipt_path()?, receipt_bytes(handle ^ 1))?;
            if read_receipt(handle).is_ok() {
                return Err(io::Error::other("wrong receipt handle accepted"));
            }
            let mut oversized = [0; 17];
            oversized[..16].copy_from_slice(&receipt_bytes(handle));
            std::fs::write(receipt_path()?, oversized)?;
            if read_receipt(handle).is_ok() {
                return Err(io::Error::other("oversized receipt accepted"));
            }
            exact_fixture_handle(handle)?;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(receipt_path()?)?;
            file.write_all(&receipt_bytes(handle))?;
            file.sync_all()?;
            drop(file);
            let elapsed = recover_in_fresh_process(handle)?;
            // Recreate only our own fixture with a different generation
            // GUID; a stale receipt must not authorize stopping it.
            let mut replacement = Session::open_with_guid(&wide(FIXTURE_NAME), WRONG_GUID)?;
            if exact_fixture_handle(handle).is_ok()
                || query_owned(&WRONG_GUID)?.map(|h| h.Value) != Some(replacement.handle.Value)
            {
                return Err(io::Error::other("stale receipt identity check failed"));
            }
            replacement.stop()?;
            if query_owned(&FIXTURE_GUID)?.is_some() {
                return Err(io::Error::other("replacement fixture still present"));
            }
            Ok(elapsed)
        })();
        drop(input);
        let exited = wait_child(&mut child.0);
        drop(child);
        reader.join().expect("controller receipt reader");
        // On failure, stop only our original independently witnessed
        // session, after its actual child exit; never stop by name alone.
        if exited.is_ok()
            && let Some(handle) = created
            && query_owned(&FIXTURE_GUID)
                .expect("final fixture query")
                .is_some()
        {
            let mut owned = Session {
                handle: exact_fixture_handle(handle).expect("final owned identity"),
                active: true,
            };
            owned.stop().expect("fallback owned stop");
        }
        let elapsed = result.expect("two-process receipt recovery protocol");
        assert!(!exited.expect("controller exited").success());
        assert!(elapsed <= Duration::from_secs(10));
        assert!(query_owned(&FIXTURE_GUID).expect("final absence").is_none());
        directory
            .remove()
            .expect("remove only owned receipt and directory");
        println!(
            "Owned ETW controller and receipt supervisor died; fresh-process witnessed recovery, corrupt/truncated/wrong-handle/oversized/stale receipt rejection and absence verified; recovery_ms={}; measured bound only",
            elapsed.as_millis()
        );
    }

    const SID_WORDS: usize = (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<u32>());

    fn fixture_sid(kind: WELL_KNOWN_SID_TYPE) -> io::Result<[u32; SID_WORDS]> {
        let mut words = [0; SID_WORDS];
        let mut size = SECURITY_MAX_SID_SIZE;
        // SAFETY: aligned, writable SID storage, fixed well-known SID type.
        if unsafe {
            CreateWellKnownSid(kind, ptr::null_mut(), words.as_mut_ptr().cast(), &mut size)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if size == 0 || size > SECURITY_MAX_SID_SIZE {
            return Err(io::Error::other("invalid well-known SID length"));
        }
        Ok(words)
    }

    fn fixture_member(kind: WELL_KNOWN_SID_TYPE) -> io::Result<bool> {
        let mut sid = fixture_sid(kind)?;
        let mut member = 0;
        // SAFETY: NULL requests current effective token; valid owned SID.
        if unsafe { CheckTokenMembership(ptr::null_mut(), sid.as_mut_ptr().cast(), &mut member) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(member != 0)
    }

    fn restricted_token() -> io::Result<OwnedHandle> {
        let mut raw = ptr::null_mut();
        // SAFETY: current process only; no foreign process or token mutation.
        if unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY,
                &mut raw,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if raw.is_null() {
            return Err(io::Error::other("missing current token"));
        }
        // SAFETY: successful OpenProcessToken returned a uniquely owned handle.
        let original = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut admin = fixture_sid(WinBuiltinAdministratorsSid)?;
        let mut perf = fixture_sid(WinBuiltinPerfLoggingUsersSid)?;
        let disabled = [
            SID_AND_ATTRIBUTES {
                Sid: admin.as_mut_ptr().cast(),
                Attributes: 0,
            },
            SID_AND_ATTRIBUTES {
                Sid: perf.as_mut_ptr().cast(),
                Attributes: 0,
            },
        ];
        let mut raw = ptr::null_mut();
        // SAFETY: create a more restrictive copy of our own primary token.
        // SID buffers live across the call; no privileges or groups are granted.
        if unsafe {
            CreateRestrictedToken(
                original.as_raw_handle(),
                DISABLE_MAX_PRIVILEGE,
                disabled.len() as u32,
                disabled.as_ptr(),
                0,
                ptr::null(),
                0,
                ptr::null(),
                &mut raw,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if raw.is_null() {
            return Err(io::Error::other("missing restricted token"));
        }
        // SAFETY: successful CreateRestrictedToken returned a new owned handle.
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    }

    fn restricted_empty_trace() -> io::Result<i32> {
        for kind in [
            WinBuiltinAdministratorsSid,
            WinBuiltinPerfLoggingUsersSid,
            WinLocalSystemSid,
            WinLocalServiceSid,
            WinNetworkServiceSid,
        ] {
            if fixture_member(kind)? {
                return Err(io::Error::other(
                    "unexpected enabled ETW controller identity",
                ));
            }
        }
        match query_owned(&FIXTURE_GUID) {
            Ok(None) => {}
            Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
                return Ok(70);
            }
            Err(error) => return Err(error),
            Ok(Some(_)) => return Err(io::Error::other("fixture already exists; no takeover")),
        }
        let mut owned = match Session::open_with_guid(&wide(FIXTURE_NAME), FIXTURE_GUID) {
            Ok(owned) => owned,
            Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
                return Ok(71);
            }
            Err(error) => return Err(error),
        };
        // No provider enabled, even if the native authorization is permissive.
        let stopped = owned.stop();
        stopped?;
        Ok(72)
    }

    #[test]
    #[ignore = "restricted primary token child of disposable hosted ETW fixture only"]
    fn restricted_trace_child() {
        hosted_guard();
        assert_eq!(
            std::env::var("TRIVZOR_CI_ETW_RESTRICTED").as_deref(),
            Ok("1")
        );
        let outcome = restricted_empty_trace().expect("restricted ETW preflight");
        // The helper has already released every owned resource.
        std::process::exit(outcome);
    }

    #[test]
    #[ignore = "disposable hosted restricted primary token ETW permission fixture only"]
    fn native_restricted_etw_permission() {
        hosted_guard();
        assert_eq!(
            std::env::var("TRIVZOR_CI_ETW_RESTRICTED").as_deref(),
            Ok("1")
        );
        assert!(
            query_owned(&FIXTURE_GUID)
                .expect("parent preflight")
                .is_none(),
            "fixture already exists; no takeover"
        );
        let token = restricted_token().expect("restrict current primary token");
        let exe: Vec<u16> = std::env::current_exe()
            .expect("current test executable")
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        let mut command =
            wide("trivzor-test --exact etw_probe::tests::restricted_trace_child --ignored");
        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut info = PROCESS_INFORMATION::default();
        // SAFETY: fixed current test executable, restricted primary token,
        // initialized inputs and output, no inherited handles or profile load.
        let launched = unsafe {
            CreateProcessAsUserW(
                token.as_raw_handle(),
                exe.as_ptr(),
                command.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                0,
                ptr::null(),
                ptr::null(),
                &startup,
                &mut info,
            )
        };
        if launched == 0 {
            let error = io::Error::last_os_error();
            if matches!(
                error.raw_os_error(),
                Some(code) if code == ERROR_PRIVILEGE_NOT_HELD as i32 || code == ERROR_ACCESS_DENIED as i32
            ) {
                println!(
                    "Restricted ETW permission INCONCLUSIVE: child launch denied; no rights changed"
                );
                return;
            }
            panic!("restricted fixture launch failed: {error}");
        }
        assert!(!info.hProcess.is_null() && !info.hThread.is_null());
        // SAFETY: both handles are uniquely owned outputs of successful launch.
        let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
        let _thread = unsafe { OwnedHandle::from_raw_handle(info.hThread) };
        // SAFETY: wait only for our directly created child process.
        if unsafe { WaitForSingleObject(process.as_raw_handle(), 15_000) } != WAIT_OBJECT_0 {
            // SAFETY: terminate only that exact owned child, never a supplied PID.
            unsafe {
                TerminateProcess(process.as_raw_handle(), 1);
                WaitForSingleObject(process.as_raw_handle(), 5000);
            }
            panic!("restricted fixture exceeded observation budget");
        }
        let mut code = 0;
        // SAFETY: confirmed exited owned child and initialized output.
        assert_ne!(
            unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) },
            0
        );
        assert!(
            query_owned(&FIXTURE_GUID)
                .expect("parent postflight")
                .is_none(),
            "unexpected trace remains; no queried-handle recovery"
        );
        match code {
            70 => println!("Restricted primary token ETW: native query denied; no start attempted"),
            71 => println!("Restricted primary token ETW: native StartTrace denied; no session"),
            72 => println!(
                "Restricted primary token ETW: empty own start/stop allowed; provider authorization unknown"
            ),
            _ => panic!("restricted child failed: exit={code}"),
        }
        println!(
            "Restricted derived token only; not independent ordinary-user/client acceptance; no provider enabled"
        );
    }

    #[test]
    #[ignore = "child of owned hosted ETW lifecycle fixture only"]
    fn owned_trace_child() {
        hosted_guard();
        assert_eq!(
            std::env::var("TRIVZOR_CI_ETW_OWNERSHIP_CHILD").as_deref(),
            Ok("1")
        );
        let owned = Session::open_with_guid(&wide(FIXTURE_NAME), FIXTURE_GUID)
            .expect("create empty owned trace");
        println!("TRIVZOR_OWNED_TRACE={:016x}", owned.handle.Value);
        std::io::stdout()
            .flush()
            .expect("flush owned trace receipt");
        // Deliberately skip Rust destruction, without enabling any provider.
        // This is a process-exit fixture, not evidence of arbitrary crashes.
        std::process::exit(0);
    }

    #[test]
    #[ignore = "disposable hosted ETW lifecycle fixture only"]
    fn native_owned_trace_cleanup_after_exit() {
        hosted_guard();
        assert!(
            query_owned(&FIXTURE_GUID)
                .expect("read-only preflight")
                .is_none(),
            "fixture already exists; no takeover"
        );
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "etw_probe::tests::owned_trace_child",
                "--ignored",
                "--nocapture",
            ])
            .env("TRIVZOR_CI_ETW_OWNERSHIP_CHILD", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn owned fixture child");
        let exited = wait_child(&mut child).expect("owned child exit status");
        assert!(exited.success(), "child did not create an owned trace");
        let mut receipt = String::new();
        child
            .stdout
            .take()
            .expect("owned child receipt pipe")
            .take(1024)
            .read_to_string(&mut receipt)
            .expect("read bounded owned trace receipt");
        let mut handles = receipt
            .lines()
            .filter_map(|line| line.strip_prefix("TRIVZOR_OWNED_TRACE="));
        let raw = handles.next().expect("missing owned trace receipt");
        assert_eq!(raw.len(), 16);
        assert!(handles.next().is_none(), "ambiguous owned trace receipt");
        let created = u64::from_str_radix(raw, 16).expect("invalid owned trace receipt");
        // Require independent exact match with the actual handle returned
        // by StartTraceW to this child, not merely a name/GUID match.
        let observed = query_owned(&FIXTURE_GUID).expect("read-only orphan query");
        let handle = observed.expect("empty session survived controller exit");
        assert_eq!(
            handle.Value, created,
            "created/query handle mismatch; no stop authorized"
        );
        let rejected_wrong_identity = query_owned(&WRONG_GUID).is_err();
        let rechecked = query_owned(&FIXTURE_GUID)
            .expect("revalidate owned fixture")
            .expect("owned fixture disappeared; no stop authorized");
        assert_eq!(
            rechecked.Value, handle.Value,
            "fixture handle changed; no stop authorized"
        );
        // Construct the stopping guard only AFTER revalidation. A mismatch
        // must never trigger implicit cleanup through Drop.
        let mut owned = Session {
            handle: rechecked,
            active: true,
        };
        let stopped = owned.stop();
        let absent = query_owned(&FIXTURE_GUID)
            .expect("post-stop read-only query")
            .is_none();
        assert!(rejected_wrong_identity);
        assert!(stopped.is_ok() && absent);
        println!(
            "Owned empty ETW session survived child exit; wrong identity rejected; exact queried handle stopped and absence independently queried. No provider enabled."
        );
    }
}
