//! Explicit hosted-only DXGI duplication-object sample, not proof of recording.
//! No frames, event payloads, strings or external process IDs retained.
#[cfg(feature = "ci-privacy-probe")]
use crate::dxgi_manifest::scope;
use crate::dxgi_manifest::{DXGKRNL, Scope, same_event, same_guid};
use std::io;
use std::sync::Mutex;
#[cfg(feature = "ci-privacy-probe")]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU32, Ordering};
#[cfg(feature = "ci-privacy-probe")]
use std::thread;
#[cfg(feature = "ci-privacy-probe")]
use std::time::{Duration, Instant};
#[cfg(feature = "ci-privacy-probe")]
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows_sys::Win32::System::Diagnostics::Etw::{EVENT_DESCRIPTOR, EVENT_RECORD};

struct Aggregate {
    descriptors: [EVENT_DESCRIPTOR; 2],
    counts: [u32; 6],
    target_pid: u32,
}

static SAMPLE_LOCK: Mutex<()> = Mutex::new(());
static ACTIVE: Mutex<Option<Aggregate>> = Mutex::new(None);
static REJECTED: AtomicU32 = AtomicU32::new(0);

fn reject() {
    let _ = REJECTED.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_add(1))
    });
}

unsafe extern "system" fn record(event: *mut EVENT_RECORD) {
    if event.is_null() {
        reject();
        return;
    }
    // SAFETY: borrowed ETW header for this callback. No UserData or extended data.
    let header = unsafe { &(*event).EventHeader };
    if !same_guid(&header.ProviderId, &DXGKRNL) {
        return;
    }
    let Ok(mut active) = ACTIVE.try_lock() else {
        reject();
        return;
    };
    let Some(state) = active.as_mut() else {
        reject();
        return;
    };
    let Some(index) = state
        .descriptors
        .iter()
        .position(|item| item.Id == header.EventDescriptor.Id)
    else {
        return;
    };
    if !same_event(&header.EventDescriptor, &state.descriptors[index]) {
        reject();
        return;
    }
    let class = if header.ProcessId == state.target_pid {
        0
    } else if header.ProcessId == 4 {
        1
    } else {
        2
    };
    let count = &mut state.counts[index * 3 + class];
    *count = count.saturating_add(1);
}

pub(crate) fn sample(
    scope: &Scope,
    action: impl FnOnce() -> io::Result<()>,
) -> io::Result<([u32; 6], io::Result<()>)> {
    sample_for(scope, std::process::id(), action)
}

pub(crate) fn sample_for(
    scope: &Scope,
    target_pid: u32,
    action: impl FnOnce() -> io::Result<()>,
) -> io::Result<([u32; 6], io::Result<()>)> {
    if target_pid == 0 || target_pid == 4 {
        return Err(io::Error::other("invalid DXGI fixture target"));
    }
    let _guard = SAMPLE_LOCK
        .try_lock()
        .map_err(|_| io::Error::other("DXGI sample already active or unavailable"))?;
    REJECTED.store(0, Ordering::Relaxed);
    {
        let mut active = ACTIVE
            .lock()
            .map_err(|_| io::Error::other("DXGI state unavailable"))?;
        *active = Some(Aggregate {
            descriptors: scope.descriptors,
            counts: [0; 6],
            target_pid,
        });
    }
    let ids = scope.descriptors.map(|item| item.Id);
    let interval =
        crate::etw_probe::interval(&DXGKRNL, ids, None, scope.keyword(), Some(record), action);
    let counts = ACTIVE
        .lock()
        .map_err(|_| io::Error::other("DXGI state unavailable"))?
        .take()
        .ok_or_else(|| io::Error::other("missing DXGI state"))?
        .counts;
    let (loss, result) = interval?;
    let rejected = REJECTED.load(Ordering::Relaxed);
    println!(
        "DXGI headers (IDs {ids:?}, each target/System/other): {counts:?}; loss={loss:?}; rejected={rejected}"
    );
    if loss != (0, 0, 0) || rejected != 0 {
        return Err(io::Error::other("DXGI ETW interval incomplete"));
    }
    Ok((counts, result))
}

#[cfg(feature = "ci-privacy-probe")]
static CANCEL: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "ci-privacy-probe")]
unsafe extern "system" fn console_control(kind: u32) -> i32 {
    if matches!(kind, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        CANCEL.store(true, Ordering::Relaxed);
        1
    } else {
        0
    }
}

#[cfg(feature = "ci-privacy-probe")]
struct ConsoleGuard;

#[cfg(feature = "ci-privacy-probe")]
impl ConsoleGuard {
    fn new() -> io::Result<Self> {
        CANCEL.store(false, Ordering::Relaxed);
        // SAFETY: static signal-only callback registered for this process.
        if unsafe { SetConsoleCtrlHandler(Some(console_control), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self)
    }
}

#[cfg(feature = "ci-privacy-probe")]
impl Drop for ConsoleGuard {
    fn drop(&mut self) {
        // SAFETY: remove precisely the callback registered by this guard.
        unsafe { SetConsoleCtrlHandler(Some(console_control), 0) };
    }
}

#[cfg(feature = "ci-privacy-probe")]
pub(crate) fn run(seconds: u64) -> io::Result<()> {
    // Accidental execution guard, not an authorization boundary. The normal
    // portable binary has no ETW controller or experimental command.
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
        || std::env::var("RUNNER_ENVIRONMENT").as_deref() != Ok("github-hosted")
    {
        return Err(io::Error::other("disposable hosted CI fixture only"));
    }
    if !(1..=15).contains(&seconds) {
        return Err(io::Error::other("DXGI sample interval outside bounds"));
    }
    let _console = ConsoleGuard::new()?;
    let scope = scope()?;
    println!(
        "Experimental DXGI duplication-object sample; not proof of screen capture or recording."
    );
    println!("No pixels or event payloads read; no file trace. Ctrl+C requests normal cleanup.");
    println!("Forced termination may leave an ETW session active; coverage remains unknown.");
    if CANCEL.load(Ordering::Relaxed) {
        return Err(io::Error::other("sample cancelled before trace start"));
    }
    let (_, action) = sample(&scope, || {
        let deadline = Instant::now() + Duration::from_secs(seconds);
        while !CANCEL.load(Ordering::Relaxed) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            thread::sleep(remaining.min(Duration::from_millis(100)));
        }
        Ok(())
    })?;
    action?;
    if CANCEL.load(Ordering::Relaxed) {
        println!("Sample interrupted by user; trace stopped normally.");
    }
    println!(
        "Lifecycle headers only; no linkage, recording, attribution or complete coverage claim."
    );
    Ok(())
}
