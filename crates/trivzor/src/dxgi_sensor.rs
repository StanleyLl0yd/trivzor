//! Explicit hosted-only DXGI duplication-object sample, not proof of recording.
//! Bounded transient header PID counts; no frames, payloads, strings or persisted PIDs.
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

const MAX_HEADER_OWNERS: usize = 64;

#[derive(Clone, Copy, Default)]
struct Owner {
    pid: u32,
    counts: [u32; 4],
}

struct Aggregate {
    descriptors: [EVENT_DESCRIPTOR; 4],
    descriptor_count: usize,
    owners: [Owner; MAX_HEADER_OWNERS],
    system: [u32; 4],
    unknown: [u32; 4],
    complete: bool,
}

impl Aggregate {
    fn new(descriptors: &[EVENT_DESCRIPTOR]) -> Self {
        let mut stored = [EVENT_DESCRIPTOR::default(); 4];
        stored[..descriptors.len()].copy_from_slice(descriptors);
        Self {
            descriptors: stored,
            descriptor_count: descriptors.len(),
            owners: [Owner::default(); MAX_HEADER_OWNERS],
            system: [0; 4],
            unknown: [0; 4],
            complete: true,
        }
    }

    fn add(&mut self, index: usize, pid: u32) -> bool {
        if !self.complete {
            return false;
        }
        let count = match pid {
            0 => &mut self.unknown[index],
            4 => &mut self.system[index],
            _ => {
                let Some(owner) = self
                    .owners
                    .iter_mut()
                    .find(|owner| owner.pid == pid || owner.pid == 0)
                else {
                    self.complete = false;
                    return false;
                };
                owner.pid = pid;
                &mut owner.counts[index]
            }
        };
        let Some(next) = count.checked_add(1) else {
            self.complete = false;
            return false;
        };
        *count = next;
        true
    }

    fn counts_for(&self, target_pid: u32) -> io::Result<[u32; 12]> {
        if !self.complete {
            return Err(io::Error::other("DXGI owner aggregation incomplete"));
        }
        let mut counts = [0; 12];
        for index in 0..self.descriptor_count {
            counts[index * 3 + 1] = self.system[index];
            counts[index * 3 + 2] = self.unknown[index];
        }
        for owner in self.owners.iter().filter(|owner| owner.pid != 0) {
            let class = if owner.pid == target_pid { 0 } else { 2 };
            for (index, count) in owner.counts.iter().enumerate() {
                let bucket = &mut counts[index * 3 + class];
                *bucket = bucket
                    .checked_add(*count)
                    .ok_or_else(|| io::Error::other("DXGI header count overflow"))?;
            }
        }
        Ok(counts)
    }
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
    let Some(index) = state.descriptors[..state.descriptor_count]
        .iter()
        .position(|item| item.Id == header.EventDescriptor.Id)
    else {
        return;
    };
    if !same_event(&header.EventDescriptor, &state.descriptors[index]) {
        reject();
        return;
    }
    if !state.add(index, header.ProcessId) {
        reject();
    }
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
    let ([counts], result) = sample_for_targets(scope, [target_pid], action)?;
    Ok((counts, result))
}

fn valid_targets(targets: &[u32]) -> bool {
    (1..=2).contains(&targets.len())
        && targets
            .iter()
            .enumerate()
            .all(|(index, pid)| *pid != 0 && *pid != 4 && !targets[..index].contains(pid))
}

pub(crate) fn sample_for_targets<const N: usize>(
    scope: &Scope,
    targets: [u32; N],
    action: impl FnOnce() -> io::Result<()>,
) -> io::Result<([[u32; 6]; N], io::Result<()>)> {
    let (counts, result) = sample_groups(scope, targets, action)?;
    Ok((
        counts.map(|row| std::array::from_fn(|index| row[index])),
        result,
    ))
}

pub(crate) fn sample_groups<const N: usize, const E: usize>(
    scope: &Scope<E>,
    targets: [u32; N],
    action: impl FnOnce() -> io::Result<()>,
) -> io::Result<([[u32; 12]; N], io::Result<()>)> {
    if !matches!(E, 2 | 4) || !valid_targets(&targets) {
        return Err(io::Error::other("invalid DXGI fixture targets"));
    }
    let _guard = SAMPLE_LOCK
        .try_lock()
        .map_err(|_| io::Error::other("DXGI sample already active or unavailable"))?;
    REJECTED.store(0, Ordering::Relaxed);
    {
        let mut active = ACTIVE
            .lock()
            .map_err(|_| io::Error::other("DXGI state unavailable"))?;
        *active = Some(Aggregate::new(&scope.descriptors));
    }
    let ids = scope.descriptors.map(|item| item.Id);
    let interval =
        crate::etw_probe::interval(&DXGKRNL, ids, None, scope.keyword(), Some(record), action);
    let state = ACTIVE
        .lock()
        .map_err(|_| io::Error::other("DXGI state unavailable"))?
        .take()
        .ok_or_else(|| io::Error::other("missing DXGI state"))?;
    let (loss, result) = interval?;
    let mut counts = [[0; 12]; N];
    for (count, pid) in counts.iter_mut().zip(targets) {
        *count = state.counts_for(pid)?;
    }
    let rejected = REJECTED.load(Ordering::Relaxed);
    let report = counts.each_ref().map(|row| &row[..E * 3]);
    println!(
        "DXGI headers (IDs {ids:?}, each target/System/other): {report:?}; loss={loss:?}; rejected={rejected}"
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_targets_require_distinct_non_system_owners() {
        assert!(valid_targets(&[101]));
        assert!(valid_targets(&[101, 202]));
        assert!(!valid_targets(&[]));
        assert!(!valid_targets(&[101, 101]));
        assert!(!valid_targets(&[0]));
        assert!(!valid_targets(&[101, 4]));
        assert!(!valid_targets(&[101, 202, 303]));
    }

    #[test]
    fn header_owners_are_independent_of_target() {
        let mut state = Aggregate::new(&[EVENT_DESCRIPTOR::default(); 2]);
        for (index, pid) in [
            (0, 101),
            (0, 101),
            (1, 101),
            (0, 202),
            (1, 202),
            (0, 4),
            (1, 4),
            (0, 0),
        ] {
            assert!(state.add(index, pid));
        }
        assert_eq!(state.counts_for(101).unwrap()[..6], [2, 1, 2, 1, 1, 1]);
        assert_eq!(state.counts_for(202).unwrap()[..6], [1, 1, 3, 1, 1, 1]);
        assert_eq!(state.counts_for(303).unwrap()[..6], [0, 1, 4, 0, 1, 2]);
    }

    #[test]
    fn four_descriptors_keep_lifecycle_and_frame_owners_separate() {
        let mut state = Aggregate::new(&[EVENT_DESCRIPTOR::default(); 4]);
        for index in 0..4 {
            assert!(state.add(index, 101));
        }
        assert!(state.add(0, 202));
        assert!(state.add(1, 202));
        assert_eq!(
            state.counts_for(101).unwrap(),
            [1, 0, 1, 1, 0, 1, 1, 0, 0, 1, 0, 0]
        );
        assert_eq!(
            state.counts_for(202).unwrap(),
            [1, 0, 1, 1, 0, 1, 0, 0, 1, 0, 0, 1]
        );
    }

    #[test]
    fn header_owner_limit_and_counter_overflow_are_incomplete() {
        let mut state = Aggregate::new(&[EVENT_DESCRIPTOR::default(); 2]);
        for pid in 100..100 + MAX_HEADER_OWNERS as u32 {
            assert!(state.add(0, pid));
        }
        assert!(state.add(1, 100));
        assert!(state.add(0, 0));
        assert!(state.add(0, 4));
        assert!(!state.add(0, 1000));
        assert!(state.counts_for(100).is_err());
        assert!(!state.add(0, 100));

        let mut state = Aggregate::new(&[EVENT_DESCRIPTOR::default(); 2]);
        assert!(state.add(0, 101));
        state.owners[0].counts[0] = u32::MAX;
        assert!(!state.add(0, 101));
        assert!(state.counts_for(101).is_err());

        let mut state = Aggregate::new(&[EVENT_DESCRIPTOR::default(); 2]);
        assert!(state.add(0, 101));
        assert!(state.add(0, 202));
        state.owners[0].counts[0] = u32::MAX;
        assert!(state.counts_for(303).is_err());
    }
}
