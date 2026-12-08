//! Owned real-time ETW interval for explicit samples and fixtures.
use crate::snapshot::wide;
use std::mem::{offset_of, size_of};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{io, ptr, thread};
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

    fn enable(
        &self,
        provider: &GUID,
        event_ids: [u16; 2],
        process_ids: Option<[u32; 2]>,
        keyword: u64,
    ) -> io::Result<()> {
        let ids = EventIds {
            filter_in: 1,
            reserved: 0,
            count: 2,
            ids: event_ids,
        };
        let pids = process_ids.unwrap_or([0; 2]);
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

pub(crate) fn interval(
    provider: &GUID,
    event_ids: [u16; 2],
    process_ids: Option<[u32; 2]>,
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
    let mut session = Session::open(&name)?;
    let mut logfile = EVENT_TRACE_LOGFILEW {
        LoggerName: name.as_mut_ptr(),
        ..Default::default()
    };
    logfile.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = callback;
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
    let result = session
        .enable(provider, event_ids, process_ids, keyword)
        .and_then(|()| action());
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
    Ok((loss, result))
}
