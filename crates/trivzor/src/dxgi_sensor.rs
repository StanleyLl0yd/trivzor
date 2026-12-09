//! Explicit DXGI duplication-object sample, not proof of screen recording.
//! No frames, event payloads, strings or external process IDs retained.
use std::mem::{offset_of, size_of};
use std::sync::Mutex;
#[cfg(feature = "ci-privacy-probe")]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU32, Ordering};
#[cfg(feature = "ci-privacy-probe")]
use std::thread;
#[cfg(feature = "ci-privacy-probe")]
use std::time::{Duration, Instant};
use std::{io, ptr, slice};
use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
#[cfg(feature = "ci-privacy-probe")]
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows_sys::Win32::System::Diagnostics::Etw::{
    EVENT_DESCRIPTOR, EVENT_RECORD, PROVIDER_EVENT_INFO, TRACE_EVENT_INFO,
    TdhEnumerateManifestProviderEvents, TdhGetManifestEventInformation,
};
use windows_sys::core::GUID;

const DXGKRNL: GUID = GUID::from_u128(0x802ec45a_1e99_4b83_9920_87c98277ba9d);
const IDS: [u16; 2] = [1073, 1078];
const TASKS: [&str; 2] = ["OutputDuplicationCreate", "OutputDuplicationDestroy"];
const PROVIDER_KEYWORDS: u64 = 0x0000_ffff_ffff_ffff;
const MAX_METADATA: usize = 1024 * 1024;
const MAX_DESCRIPTORS: usize = 4096;

fn same_guid(left: &GUID, right: &GUID) -> bool {
    left.data1 == right.data1
        && left.data2 == right.data2
        && left.data3 == right.data3
        && left.data4 == right.data4
}

struct Metadata {
    words: Vec<u64>,
    used: usize,
}

impl Metadata {
    fn bytes(&self) -> &[u8] {
        // SAFETY: initialized allocation, used checked against its capacity.
        unsafe { slice::from_raw_parts(self.words.as_ptr().cast(), self.used) }
    }
}

fn metadata(mut query: impl FnMut(*mut u8, *mut u32) -> u32) -> io::Result<Metadata> {
    let mut size = 0;
    let status = query(ptr::null_mut(), &mut size);
    if status != ERROR_INSUFFICIENT_BUFFER {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let capacity = size as usize;
    if capacity == 0 || capacity > MAX_METADATA {
        return Err(io::Error::other("invalid manifest metadata size"));
    }
    let mut words = vec![0u64; capacity.div_ceil(size_of::<u64>())];
    let status = query(words.as_mut_ptr().cast(), &mut size);
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let used = size as usize;
    if used == 0 || used > capacity {
        return Err(io::Error::other("invalid returned manifest metadata size"));
    }
    Ok(Metadata { words, used })
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn descriptor(bytes: &[u8], offset: usize) -> Option<EVENT_DESCRIPTOR> {
    let value = bytes.get(offset..offset.checked_add(size_of::<EVENT_DESCRIPTOR>())?)?;
    // SAFETY: exact checked initialized range; descriptor contains integers.
    Some(unsafe { ptr::read_unaligned(value.as_ptr().cast()) })
}

fn task_matches(bytes: &[u8], offset: usize, expected: &str) -> bool {
    if offset < offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray) || !offset.is_multiple_of(2) {
        return false;
    }
    let Some(value) = bytes.get(offset..) else {
        return false;
    };
    let mut units = value
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_ne_bytes(*pair));
    expected
        .encode_utf16()
        .all(|unit| units.next() == Some(unit))
        && units.next() == Some(0)
}

fn same_event(left: &EVENT_DESCRIPTOR, right: &EVENT_DESCRIPTOR) -> bool {
    left.Id == right.Id
        && left.Version == right.Version
        && left.Opcode == right.Opcode
        && left.Task == right.Task
        && left.Channel == right.Channel
}

pub(crate) struct Scope {
    descriptors: [EVENT_DESCRIPTOR; 2],
    keyword: u64,
}

impl Scope {
    pub(crate) fn keyword(&self) -> u64 {
        self.keyword
    }
}

pub(crate) fn scope() -> io::Result<Scope> {
    let mut provider = DXGKRNL;
    let provider_ptr = ptr::addr_of_mut!(provider);
    let list = metadata(|buffer, size| {
        // SAFETY: fixed GUID, documented null size query or sized output.
        unsafe { TdhEnumerateManifestProviderEvents(provider_ptr, buffer.cast(), size) }
    })?;
    let bytes = list.bytes();
    let count = read_u32(bytes, offset_of!(PROVIDER_EVENT_INFO, NumberOfEvents))
        .ok_or_else(|| io::Error::other("missing provider descriptor count"))?
        as usize;
    let start = offset_of!(PROVIDER_EVENT_INFO, EventDescriptorsArray);
    if count == 0
        || count > MAX_DESCRIPTORS
        || start + count * size_of::<EVENT_DESCRIPTOR>() > bytes.len()
    {
        return Err(io::Error::other("invalid provider descriptor list"));
    }
    let mut selected = [None; 2];
    for index in 0..count {
        let item = descriptor(bytes, start + index * size_of::<EVENT_DESCRIPTOR>())
            .ok_or_else(|| io::Error::other("invalid event descriptor"))?;
        if item.Version != 0 {
            continue;
        }
        let Some(slot) = IDS.iter().position(|id| *id == item.Id) else {
            continue;
        };
        if selected[slot].replace(item).is_some() {
            return Err(io::Error::other("ambiguous DXGI event descriptor"));
        }
    }
    let [Some(create), Some(destroy)] = selected else {
        return Err(io::Error::other("DXGI v0 lifecycle manifest unavailable"));
    };
    let descriptors = [create, destroy];
    let mut keyword = 0;
    for (index, item) in descriptors.iter().enumerate() {
        let bits = item.Keyword & PROVIDER_KEYWORDS;
        if item.Opcode != 0 || item.Task == 0 || bits == 0 {
            return Err(io::Error::other("unsupported DXGI lifecycle descriptor"));
        }
        let mut requested = *item;
        let item_ptr = ptr::addr_of_mut!(requested);
        let info = metadata(|buffer, size| {
            // SAFETY: live fixed GUID and exact descriptor, checked output.
            unsafe { TdhGetManifestEventInformation(provider_ptr, item_ptr, buffer.cast(), size) }
        })?;
        let info_bytes = info.bytes();
        if info_bytes.len() < offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray) {
            return Err(io::Error::other("truncated DXGI event metadata"));
        }
        // SAFETY: checked fixed header includes the full integer-only GUID.
        let actual_provider: GUID = unsafe {
            ptr::read_unaligned(
                info_bytes
                    .as_ptr()
                    .add(offset_of!(TRACE_EVENT_INFO, ProviderGuid))
                    .cast(),
            )
        };
        let actual = descriptor(info_bytes, offset_of!(TRACE_EVENT_INFO, EventDescriptor))
            .ok_or_else(|| io::Error::other("missing DXGI descriptor"))?;
        let task = read_u32(info_bytes, offset_of!(TRACE_EVENT_INFO, TaskNameOffset))
            .ok_or_else(|| io::Error::other("missing DXGI task name"))? as usize;
        if !same_guid(&actual_provider, &DXGKRNL)
            || !same_event(&actual, item)
            || !task_matches(info_bytes, task, TASKS[index])
        {
            return Err(io::Error::other(
                "DXGI lifecycle manifest identity mismatch",
            ));
        }
        keyword |= bits;
    }
    Ok(Scope {
        descriptors,
        keyword,
    })
}

struct Aggregate {
    descriptors: [EVENT_DESCRIPTOR; 2],
    counts: [u32; 6],
    own_pid: u32,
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
    let Some(index) = IDS.iter().position(|id| *id == header.EventDescriptor.Id) else {
        return;
    };
    let Ok(mut active) = ACTIVE.try_lock() else {
        reject();
        return;
    };
    let Some(state) = active.as_mut() else {
        reject();
        return;
    };
    if !same_event(&header.EventDescriptor, &state.descriptors[index]) {
        reject();
        return;
    }
    let class = if header.ProcessId == state.own_pid {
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
            own_pid: std::process::id(),
        });
    }
    let interval =
        crate::etw_probe::interval(&DXGKRNL, IDS, None, scope.keyword(), Some(record), action);
    let counts = ACTIVE
        .lock()
        .map_err(|_| io::Error::other("DXGI state unavailable"))?
        .take()
        .ok_or_else(|| io::Error::other("missing DXGI state"))?
        .counts;
    let (loss, result) = interval?;
    let rejected = REJECTED.load(Ordering::Relaxed);
    println!(
        "DXGI lifecycle headers (create own/System/other, destroy own/System/other): {counts:?}; loss={loss:?}; rejected={rejected}"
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
    fn manifest_name_requires_exact_bounded_terminator() {
        let offset = offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray);
        let mut bytes = vec![0; offset];
        for unit in "OutputDuplicationCreate".encode_utf16().chain([0]) {
            bytes.extend_from_slice(&unit.to_ne_bytes());
        }
        assert!(task_matches(&bytes, offset, TASKS[0]));
        assert!(!task_matches(&bytes, offset, TASKS[1]));
        assert!(!task_matches(&bytes, offset + 1, TASKS[0]));
        assert!(!task_matches(&bytes[..bytes.len() - 2], offset, TASKS[0]));
        assert!(!task_matches(&bytes, 0, TASKS[0]));
        assert!(descriptor(&[], 0).is_none());
        assert!(descriptor(&bytes, usize::MAX).is_none());
    }
}
