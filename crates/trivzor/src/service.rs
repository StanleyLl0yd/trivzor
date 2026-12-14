//! Hosted, explicitly installed SCM lifecycle fixture. Not a portable feature.
use crate::snapshot::wide;
use crate::subscription::{Read, Subscription, permission_failure};
use std::ffi::c_void;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;
use std::{io, ptr};
use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR};
use windows_sys::Win32::System::Services::*;

const NAME: &str = "TrivzorM0Fixture";
const ACCESS_UNAVAILABLE: u32 = 1;
const SENSOR_FAILURE: u32 = 2;
const INTERVAL_INCOMPLETE: u32 = 3;
const STATUS_FAILURE: u32 = 4;
const CALLBACK_PANIC: u32 = 5;
const OWNERSHIP_DENIED: u32 = 6;
const OWNERSHIP_FAILURE: u32 = 7;
const OWNERSHIP_BUSY: u32 = 8;
const ETW_QUERY_DENIED: u32 = 9;
const ETW_START_DENIED: u32 = 10;
const ETW_FAILURE: u32 = 11;
static ETW_MODE: AtomicBool = AtomicBool::new(false);
static OWNERSHIP_MODE: AtomicBool = AtomicBool::new(false);
static STOP: AtomicBool = AtomicBool::new(false);
// Serialize SCM status reports; the final STOPPED report consumes the handle.
static STATUS_HANDLE: Mutex<usize> = Mutex::new(0);
static RESULT: AtomicU32 = AtomicU32::new(STATUS_FAILURE);

fn status(state: u32, outcome: u32) -> SERVICE_STATUS {
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: if state == SERVICE_STOPPED && outcome != 0 {
            ERROR_SERVICE_SPECIFIC_ERROR
        } else {
            0
        },
        dwServiceSpecificExitCode: if state == SERVICE_STOPPED { outcome } else { 0 },
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { 10_000 } else { 0 },
    }
}

fn report(state: u32, outcome: u32) -> io::Result<()> {
    let mut slot = STATUS_HANDLE
        .lock()
        .map_err(|_| io::Error::other("SCM status state poisoned"))?;
    let handle = *slot as SERVICE_STATUS_HANDLE;
    if handle.is_null() {
        return Err(io::Error::other("SCM status handle unavailable"));
    }
    // SAFETY: handle obtained by RegisterServiceCtrlHandlerExW, valid until
    // the single final STOPPED report; status is fully initialized.
    let success = unsafe { SetServiceStatus(handle, &status(state, outcome)) } != 0;
    let result = if success {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    };
    if state == SERVICE_STOPPED {
        *slot = 0;
    }
    result
}

unsafe extern "system" fn control(
    code: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if STOP.load(Ordering::Acquire) {
                return 0;
            }
            // SCM serializes controls. Publish STOP_PENDING before allowing
            // the service thread to publish its final STOPPED status.
            let result = report(SERVICE_STOP_PENDING, 0);
            STOP.store(true, Ordering::Release);
            match result {
                Ok(()) => 0,
                Err(error) => error.raw_os_error().map_or(1, |code| code as u32),
            }
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn open_failure(error: &io::Error) -> u32 {
    if permission_failure(error) {
        ACCESS_UNAVAILABLE
    } else {
        SENSOR_FAILURE
    }
}

fn serve() -> io::Result<u32> {
    report(SERVICE_START_PENDING, 0)?;
    let (mut sensor, mut outcome) = match Subscription::open() {
        Ok(sensor) => (Some(sensor), 0),
        Err(error) => (None, open_failure(&error)),
    };
    // RUNNING describes SCM lifecycle only, not Security coverage. If the
    // least-privileged fixture lacks access, stay stoppable and report the gap.
    report(SERVICE_RUNNING, 0)?;
    while !STOP.load(Ordering::Acquire) {
        let Some(active) = &sensor else {
            std::thread::sleep(Duration::from_secs(1));
            continue;
        };
        match active.poll() {
            Ok(Read::Empty) => {
                if active.wait(Duration::from_secs(1)).is_err() {
                    outcome = SENSOR_FAILURE;
                    sensor = None;
                }
            }
            Ok(Read::Ignored | Read::Observed(_)) => {}
            Ok(Read::Rejected(_)) => outcome = INTERVAL_INCOMPLETE,
            Err(_) => {
                outcome = SENSOR_FAILURE;
                sensor = None;
            }
        }
    }
    // The control handler has already published STOP_PENDING. Unregister
    // the subscription before reporting STOPPED; never imply replay or loss-free coverage.
    if let Some(active) = sensor {
        match active.finish() {
            Ok(0) => {}
            Ok(_) if outcome == 0 => outcome = INTERVAL_INCOMPLETE,
            Ok(_) => {}
            Err(_) => outcome = SENSOR_FAILURE,
        }
    }
    Ok(outcome)
}

fn fixture_stage() -> Result<(std::path::PathBuf, String), u32> {
    let exe = std::env::current_exe().map_err(|_| OWNERSHIP_FAILURE)?;
    let stage = exe.parent().ok_or(OWNERSHIP_FAILURE)?;
    let nonce = stage
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("TrivzorM0Fixture-"))
        .ok_or(OWNERSHIP_FAILURE)?;
    if nonce.len() != 32 || !nonce.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(OWNERSHIP_FAILURE);
    }
    Ok((stage.to_path_buf(), nonce.to_owned()))
}

fn ownership_marker() -> Result<std::fs::File, u32> {
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::windows::fs::OpenOptionsExt;

    const INITIAL: &[u8] = b"TRIVZOR-OWNERSHIP-0\n";
    const FIRST: &[u8] = b"TRIVZOR-OWNERSHIP-1\n";
    const RESTART: &[u8] = b"TRIVZOR-OWNERSHIP-2\n";
    let (stage, _) = fixture_stage()?;
    // Existing administrator-owned fixture file only; hold the nonshared
    // handle for the entire running interval, never create or replace a file.
    let marker = stage.join("ownership").join("marker.txt");
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(marker)
        .map_err(|error| match error.raw_os_error() {
            Some(5) => OWNERSHIP_DENIED,
            Some(32) => OWNERSHIP_BUSY,
            _ => OWNERSHIP_FAILURE,
        })?;
    let mut bytes = [0; INITIAL.len()];
    let result = (|| -> io::Result<()> {
        if file.metadata()?.len() != INITIAL.len() as u64 {
            return Err(io::Error::other("unexpected fixture marker length"));
        }
        file.read_exact(&mut bytes)?;
        let next = match bytes.as_slice() {
            INITIAL => FIRST,
            FIRST => RESTART,
            _ => return Err(io::Error::other("unexpected fixture marker contents")),
        };
        file.seek(SeekFrom::Start(0))?;
        file.write_all(next)?;
        file.sync_all()
    })();
    result.map_err(|_| OWNERSHIP_FAILURE)?;
    Ok(file)
}

fn serve_ownership() -> io::Result<u32> {
    report(SERVICE_START_PENDING, 0)?;
    let (file, outcome) = match ownership_marker() {
        Ok(file) => (Some(file), 0),
        Err(outcome) => (None, outcome),
    };
    report(SERVICE_RUNNING, 0)?;
    while !STOP.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(file);
    Ok(outcome)
}

fn etw_receipt() -> Result<(std::fs::File, String), u32> {
    use std::io::Read;
    use std::os::windows::fs::OpenOptionsExt;

    let (stage, nonce) = fixture_stage()?;
    // Precreated administrator-owned file in the existing protected fixture
    // directory. Never create, replace, truncate or take ownership.
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(stage.join("ownership").join("etw-receipt.bin"))
        .map_err(|error| match error.raw_os_error() {
            Some(5) => OWNERSHIP_DENIED,
            Some(32) => OWNERSHIP_BUSY,
            _ => OWNERSHIP_FAILURE,
        })?;
    let mut bytes = [0; 32];
    if file.metadata().map_err(|_| OWNERSHIP_FAILURE)?.len() != 32
        || file.read_exact(&mut bytes).is_err()
        || bytes != [0; 32]
    {
        return Err(OWNERSHIP_FAILURE);
    }
    Ok((file, nonce))
}

fn serve_etw() -> io::Result<u32> {
    use crate::etw_probe::EmptyTraceOutcome;

    report(SERVICE_START_PENDING, 0)?;
    let (receipt, outcome) = match etw_receipt() {
        Ok((mut file, nonce)) => {
            let outcome = match crate::etw_probe::service_empty_trace(&nonce, &mut file) {
                EmptyTraceOutcome::Verified => 0,
                EmptyTraceOutcome::QueryDenied => ETW_QUERY_DENIED,
                EmptyTraceOutcome::StartDenied => ETW_START_DENIED,
                EmptyTraceOutcome::Failed => ETW_FAILURE,
            };
            (Some(file), outcome)
        }
        Err(outcome) => (None, outcome),
    };
    report(SERVICE_RUNNING, 0)?;
    while !STOP.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(receipt);
    Ok(outcome)
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name = wide(NAME);
    // SAFETY: static handler, no borrowed context, valid NUL-terminated name.
    let handle =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), ptr::null()) };
    if handle.is_null() {
        return;
    }
    if let Ok(mut slot) = STATUS_HANDLE.lock() {
        *slot = handle as usize;
    } else {
        return;
    }
    let outcome = match std::panic::catch_unwind(|| {
        if ETW_MODE.load(Ordering::Acquire) {
            serve_etw()
        } else if OWNERSHIP_MODE.load(Ordering::Acquire) {
            serve_ownership()
        } else {
            serve()
        }
    }) {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(_)) => STATUS_FAILURE,
        Err(_) => CALLBACK_PANIC,
    };
    RESULT.store(outcome, Ordering::Release);
    // Final status is reported once. All subscription resources are gone.
    if report(SERVICE_STOPPED, outcome).is_err() {
        RESULT.store(STATUS_FAILURE, Ordering::Release);
    }
}

pub(crate) fn run(ownership: bool, etw: bool) -> io::Result<()> {
    OWNERSHIP_MODE.store(ownership, Ordering::Release);
    ETW_MODE.store(etw, Ordering::Release);
    let mut name = wide(NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: terminated table, name valid for entire synchronous dispatcher.
    // Outside SCM this fails; there is no fallback execution or installation.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let result = RESULT.load(Ordering::Acquire);
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "service fixture outcome={result}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scm_lifecycle_never_conflates_running_and_coverage() {
        let starting = status(SERVICE_START_PENDING, 0);
        assert_eq!(starting.dwControlsAccepted, 0);
        assert_eq!(starting.dwCheckPoint, 1);
        let running = status(SERVICE_RUNNING, ACCESS_UNAVAILABLE);
        assert_eq!(running.dwServiceSpecificExitCode, 0);
        assert_eq!(
            running.dwControlsAccepted,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        );
        let stopping = status(SERVICE_STOP_PENDING, 0);
        assert_eq!(stopping.dwControlsAccepted, 0);
        let stopped = status(SERVICE_STOPPED, ACCESS_UNAVAILABLE);
        assert_eq!(stopped.dwWin32ExitCode, ERROR_SERVICE_SPECIFIC_ERROR);
        assert_eq!(stopped.dwServiceSpecificExitCode, ACCESS_UNAVAILABLE);
        assert_eq!(stopped.dwWaitHint, 0);
        assert_eq!(
            open_failure(&io::Error::from_raw_os_error(5)),
            ACCESS_UNAVAILABLE
        );
        assert_eq!(open_failure(&io::Error::other("fixture")), SENSOR_FAILURE);
    }
}
