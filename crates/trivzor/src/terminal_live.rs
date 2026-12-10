//! Future-only, payload-free fixed operational record counters.
use crate::snapshot::{Handle, wide};
use crate::terminal_history::{ALL_KINDS, KINDS};
use std::ffi::c_void;
use std::io::{self, Write};
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EVT_SUBSCRIBE_NOTIFY_ACTION, EvtSubscribe, EvtSubscribeActionDeliver,
    EvtSubscribeActionError, EvtSubscribeStrict, EvtSubscribeToFutureEvents,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, ResetEvent, SetEvent, WaitForSingleObject,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Status {
    #[default]
    NotOpen,
    Open,
    Failed(Option<u32>),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counter {
    status: Status,
    count: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Snapshot {
    counters: [Counter; ALL_KINDS.len()],
}

#[derive(Clone, Copy)]
enum Group {
    Terminal,
    Admin,
    All,
}

impl Group {
    fn range(self) -> std::ops::Range<usize> {
        match self {
            Self::Terminal => 0..KINDS.len(),
            Self::Admin => KINDS.len()..ALL_KINDS.len(),
            Self::All => 0..ALL_KINDS.len(),
        }
    }
}

impl Snapshot {
    pub(crate) fn display(&self) -> String {
        format!(
            "{}\r\n\r\n{}",
            self.display_group(Group::Terminal),
            self.display_group(Group::Admin)
        )
    }

    fn display_group(&self, group: Group) -> String {
        let mut text = match group {
            Group::Terminal => crate::tr!(
                "Terminal Services live records (v0, this run, separate counts):\r\n",
                "Новые записи Terminal Services (v0, этот запуск, отдельные счётчики):\r\n"
            ),
            Group::Admin => crate::tr!(
                "WinRM / WMI live records (v0, this run, separate counts):\r\n",
                "Новые записи WinRM / WMI (v0, этот запуск, отдельные счётчики):\r\n"
            ),
            Group::All => return self.display(),
        }
        .to_owned();
        let range = group.range();
        for (kind, counter) in ALL_KINDS[range.clone()]
            .iter()
            .copied()
            .zip(self.counters[range].iter().copied())
        {
            let status = match counter.status {
                Status::NotOpen => crate::tr!("not open", "не открыта").into(),
                Status::Open => crate::tr!("subscription open", "подписка открыта").into(),
                Status::Failed(Some(code)) => crate::trf!(
                    "unavailable/interrupted (Win32 {code}); reopen app",
                    "недоступна/прервана (Win32 {code}); перезапустите приложение"
                ),
                Status::Failed(None) => crate::tr!(
                    "unavailable/interrupted; reopen app",
                    "недоступна/прервана; перезапустите приложение"
                )
                .into(),
            };
            text.push_str(&format!(
                "{} ({}): {} | {status}\r\n",
                kind.label(),
                kind.id,
                counter.count
            ));
        }
        text.push_str(match group {
            Group::Terminal => crate::tr!(
                "Future matching records only. Counts are not unique sessions, remote origin or successful desktop access. Delivery and loss coverage unknown.",
                "Только новые подходящие записи. Счётчики не означают уникальные сеансы, удалённый источник или успешный доступ к рабочему столу. Доставка и потери не подтверждены."
            ),
            _ => crate::tr!(
                "Future matching records only. Creation and error records do not establish remote origin, command execution or malicious activity. Delivery and loss coverage unknown.",
                "Только новые подходящие записи. Записи создания и ошибок не доказывают удалённый источник, выполнение команд или вредоносную активность. Доставка и потери не подтверждены."
            ),
        });
        text
    }

    fn complete_open(&self, group: Group) -> bool {
        self.counters[group.range()]
            .iter()
            .all(|counter| counter.status == Status::Open)
    }

    pub(crate) fn unavailable() -> Self {
        Self {
            counters: [Counter {
                status: Status::Failed(None),
                count: 0,
            }; ALL_KINDS.len()],
        }
    }

    pub(crate) fn interrupted(mut self) -> Self {
        for counter in &mut self.counters {
            if counter.status == Status::Open {
                counter.status = Status::Failed(None);
            }
        }
        self
    }
}

// One independent registration per process. A reserved nonreused range of
// opaque integers identifies the fixed native filters.
static NEXT: AtomicUsize = AtomicUsize::new(1);
static SLOT: Mutex<Option<State>> = Mutex::new(None);

struct State {
    base: usize,
    signal: usize,
    snapshot: Snapshot,
}

impl State {
    fn notify(
        &mut self,
        id: usize,
        action: EVT_SUBSCRIBE_NOTIFY_ACTION,
        event: EVT_HANDLE,
    ) -> bool {
        let Some(index) = id
            .checked_sub(self.base)
            .filter(|index| *index < ALL_KINDS.len())
        else {
            return false;
        };
        let counter = &mut self.snapshot.counters[index];
        if counter.status != Status::Open {
            return false;
        }
        if action == EvtSubscribeActionDeliver && event != 0 {
            if let Some(next) = counter.count.checked_add(1) {
                counter.count = next;
            } else {
                counter.status = Status::Failed(None);
            }
        } else if action == EvtSubscribeActionError {
            counter.status = Status::Failed(Some(event as u32));
        } else {
            counter.status = Status::Failed(None);
        }
        true
    }
}

unsafe extern "system" fn callback(
    action: EVT_SUBSCRIBE_NOTIFY_ACTION,
    context: *const c_void,
    event: EVT_HANDLE,
) -> u32 {
    // The event is borrowed and never rendered, copied, closed or retained.
    // The callback only increments a fixed counter or records a native error.
    let mut slot = SLOT.lock().unwrap_or_else(|error| error.into_inner());
    let Some(state) = slot.as_mut() else {
        return 0;
    };
    if !state.notify(context as usize, action, event) {
        return 0;
    }
    // SAFETY: the live registration owns this signal. The same lock
    // protects reset and removes the registration before closing it.
    if unsafe { SetEvent(state.signal as HANDLE) } == 0 {
        state.snapshot = state.snapshot.interrupted();
    }
    0
}

struct Signal(HANDLE);
impl Drop for Signal {
    fn drop(&mut self) {
        // SAFETY: owns a live unnamed event handle.
        unsafe { CloseHandle(self.0) };
    }
}

struct Registration(usize);
impl Drop for Registration {
    fn drop(&mut self) {
        let mut slot = SLOT.lock().unwrap_or_else(|error| error.into_inner());
        if slot.as_ref().is_some_and(|state| state.base == self.0) {
            *slot = None;
        }
    }
}

// Drop registration before native subscriptions, signal last. No lock is
// held across EvtSubscribe or EvtClose. Late callbacks cannot match new IDs.
pub(crate) struct Live {
    registration: Registration,
    _handles: [Option<Handle>; ALL_KINDS.len()],
    signal: Signal,
}

impl Live {
    pub(crate) fn open() -> io::Result<Self> {
        Self::open_mode(EvtSubscribeToFutureEvents, Group::All)
    }

    fn open_mode(mode: u32, group: Group) -> io::Result<Self> {
        // SAFETY: default security, unnamed non-inheritable manual-reset event.
        let signal = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if signal.is_null() {
            return Err(io::Error::last_os_error());
        }
        let signal = Signal(signal);
        let base = NEXT
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| {
                id.checked_add(ALL_KINDS.len())
            })
            .map_err(|_| io::Error::other("Operational record registration identity exhausted"))?;
        {
            let mut slot = SLOT
                .lock()
                .map_err(|_| io::Error::other("Operational record state poisoned"))?;
            if slot.is_some() {
                return Err(io::Error::other(
                    "Operational record registration already open",
                ));
            }
            *slot = Some(State {
                base,
                signal: signal.0 as usize,
                snapshot: Snapshot::default(),
            });
        }
        // Construct the owner before opening subscriptions so early errors
        // also remove registration before closing any native handles.
        let mut live = Self {
            registration: Registration(base),
            _handles: std::array::from_fn(|_| None),
            signal,
        };
        let range = group.range();
        for (index, handle_slot) in live
            ._handles
            .iter_mut()
            .enumerate()
            .take(range.end)
            .skip(range.start)
        {
            let kind = ALL_KINDS[index];
            let channel = wide(&kind.channel());
            let filter = wide(&kind.filter());
            {
                let mut slot = SLOT
                    .lock()
                    .map_err(|_| io::Error::other("Operational record state poisoned"))?;
                let state = slot
                    .as_mut()
                    .filter(|state| state.base == base)
                    .ok_or_else(|| io::Error::other("Operational record state unavailable"))?;
                state.snapshot.counters[index].status = Status::Open;
            }
            // SAFETY: fixed local channel/filter, opaque nonreused integer,
            // static callback, valid UTF-16 buffers. No payload reads.
            let handle = unsafe {
                EvtSubscribe(
                    0,
                    ptr::null_mut(),
                    channel.as_ptr(),
                    filter.as_ptr(),
                    0,
                    (base + index) as *const c_void,
                    Some(callback),
                    mode | EvtSubscribeStrict,
                )
            };
            if handle == 0 {
                let code = io::Error::last_os_error()
                    .raw_os_error()
                    .map(|value| value as u32);
                let mut slot = SLOT
                    .lock()
                    .map_err(|_| io::Error::other("Operational record state poisoned"))?;
                let state = slot
                    .as_mut()
                    .filter(|state| state.base == base)
                    .ok_or_else(|| io::Error::other("Operational record state unavailable"))?;
                let counter = &mut state.snapshot.counters[index];
                if counter.status == Status::Open {
                    counter.status = Status::Failed(code);
                }
            } else {
                *handle_slot = Some(Handle(handle));
            }
        }
        Ok(live)
    }

    pub(crate) fn signal_handle(&self) -> HANDLE {
        self.signal.0
    }

    pub(crate) fn sample(&self) -> io::Result<Snapshot> {
        let mut slot = SLOT
            .lock()
            .map_err(|_| io::Error::other("Operational record state poisoned"))?;
        let state = slot
            .as_mut()
            .filter(|state| state.base == self.registration.0)
            .ok_or_else(|| io::Error::other("Operational record state unavailable"))?;
        // SAFETY: owned live signal; callback and reset share this lock.
        if unsafe { ResetEvent(self.signal.0) } == 0 {
            state.snapshot = state.snapshot.interrupted();
        }
        Ok(state.snapshot)
    }

    fn wait(&self, duration: Duration) -> io::Result<()> {
        // SAFETY: live owned signal, finite bounded wait.
        match unsafe {
            WaitForSingleObject(self.signal.0, duration.as_millis().clamp(1, 2000) as u32)
        } {
            WAIT_OBJECT_0 | WAIT_TIMEOUT => Ok(()),
            WAIT_FAILED => Err(io::Error::last_os_error()),
            _ => Err(io::Error::other(
                "unexpected operational record wait result",
            )),
        }
    }
}

pub(crate) fn run(seconds: u64) -> io::Result<()> {
    run_group(seconds, Group::Terminal)
}

pub(crate) fn run_admin(seconds: u64) -> io::Result<()> {
    run_group(seconds, Group::Admin)
}

fn run_group(seconds: u64, group: Group) -> io::Result<()> {
    let live = Live::open_mode(EvtSubscribeToFutureEvents, group)?;
    if matches!(group, Group::Admin) && live.sample()?.complete_open(group) {
        println!(
            "{}",
            crate::tr!(
                "WinRM / WMI subscriptions open; coverage unknown.",
                "Подписки WinRM / WMI открыты; покрытие неизвестно."
            )
        );
        io::stdout().flush()?;
    }
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < deadline {
        let _ = live.sample()?;
        live.wait(deadline.saturating_duration_since(Instant::now()))?;
    }
    let snapshot = live.sample()?;
    println!("{}", snapshot.display_group(group));
    if snapshot.complete_open(group) {
        Ok(())
    } else {
        Err(io::Error::other(crate::tr!(
            "Operational record subscriptions incomplete",
            "Подписки на операционные записи неполные"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::terminal_history::{Count, sample_kind};

    #[test]
    fn exact_context_counters_and_sticky_failure() {
        let mut state = State {
            base: 101,
            signal: 0,
            snapshot: Snapshot::default(),
        };
        state.snapshot.counters[0].status = Status::Open;
        state.snapshot.counters[1].status = Status::Open;
        assert!(!state.notify(100, EvtSubscribeActionDeliver, 1));
        assert!(!state.notify(109, EvtSubscribeActionDeliver, 1));
        assert!(!state.notify(106, EvtSubscribeActionDeliver, 1));
        assert!(!state.notify(103, EvtSubscribeActionDeliver, 1));
        assert!(state.notify(102, EvtSubscribeActionDeliver, 1));
        assert_eq!(state.snapshot.counters[0].count, 0);
        assert_eq!(state.snapshot.counters[1].count, 1);
        assert!(state.notify(102, EvtSubscribeActionError, 5));
        assert!(!state.notify(102, EvtSubscribeActionDeliver, 1));
        assert_eq!(
            state.snapshot.counters[1],
            Counter {
                status: Status::Failed(Some(5)),
                count: 1
            }
        );
        state.snapshot.counters[0].count = u64::MAX;
        assert!(state.notify(101, EvtSubscribeActionDeliver, 1));
        assert_eq!(state.snapshot.counters[0].status, Status::Failed(None));
        assert_eq!(state.snapshot.counters[0].count, u64::MAX);
        let admin = KINDS.len();
        state.snapshot.counters[admin].status = Status::Open;
        assert!(state.notify(101 + admin, EvtSubscribeActionDeliver, 1));
        assert_eq!(state.snapshot.counters[admin].count, 1);
        assert_eq!(state.snapshot.counters[1].count, 1);
        assert_eq!(state.snapshot.counters[admin + 1], Counter::default());
    }

    #[test]
    #[ignore = "read-only bounded hosted native replay fixture, not production replay"]
    fn native_terminal_subscription_delivery() {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        assert_eq!(
            std::env::var("TRIVZOR_CI_TERMINAL_SAMPLE").as_deref(),
            Ok("1")
        );
        verify_existing(Group::Terminal);
    }

    #[test]
    #[ignore = "read-only bounded hosted native replay fixture, not production replay"]
    fn native_admin_subscription_delivery() {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        assert_eq!(std::env::var("TRIVZOR_CI_ADMIN_SAMPLE").as_deref(), Ok("1"));
        verify_existing(Group::Admin);
    }

    fn verify_existing(group: Group) {
        // Test actual callback delivery from existing records only.
        let deadline = Instant::now() + Duration::from_secs(8);
        let expected: Vec<u64> = group
            .range()
            .map(|index| match sample_kind(ALL_KINDS[index], deadline) {
                Count::Exhausted(n) => n as u64,
                Count::Bounded => 8,
                other => panic!("read-only fixture sample unavailable: {other:?}"),
            })
            .collect();
        let live = Live::open_mode(
            windows_sys::Win32::System::EventLog::EvtSubscribeStartAtOldestRecord,
            group,
        )
        .expect("native replay subscription");
        let deadline = Instant::now() + Duration::from_secs(10);
        let snapshot = loop {
            let sample = live.sample().expect("native replay counters");
            assert!(
                sample.complete_open(group),
                "native replay interrupted: {sample:?}"
            );
            if sample.counters[group.range()]
                .iter()
                .zip(&expected)
                .all(|(counter, n)| counter.count >= *n)
            {
                break sample;
            }
            assert!(
                Instant::now() < deadline,
                "native replay delivery incomplete: {sample:?}"
            );
            live.wait(deadline.saturating_duration_since(Instant::now()))
                .unwrap();
        };
        drop(live);
        for (index, n) in group.range().zip(expected) {
            let kind = ALL_KINDS[index];
            let counter = snapshot.counters[index];
            if n == 0 {
                println!(
                    "Operational record {}: INCONCLUSIVE (no existing v0 records at query)",
                    kind.id
                );
            } else {
                println!(
                    "Operational record {}: native existing-record callback delivery >= {n}, observed {}",
                    kind.id, counter.count
                );
            }
        }
        let future = Live::open_mode(EvtSubscribeToFutureEvents, group)
            .expect("future-only subscription reopen");
        assert!(future.sample().unwrap().complete_open(group));
        let snapshot = future.sample().unwrap();
        for index in Group::All
            .range()
            .filter(|index| !group.range().contains(index))
        {
            assert_eq!(snapshot.counters[index], Counter::default());
        }
    }
}
