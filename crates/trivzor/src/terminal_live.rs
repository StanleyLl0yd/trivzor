//! Future-only, payload-free Terminal Services record counters.
use crate::snapshot::{Handle, wide};
use crate::terminal_history::KINDS;
use std::ffi::c_void;
use std::io;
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
    counters: [Counter; 5],
}

impl Snapshot {
    pub(crate) fn display(&self) -> String {
        let mut text = crate::tr!(
            "Terminal Services live records (v0, this run, separate counts):\r\n",
            "Новые записи Terminal Services (v0, этот запуск, отдельные счётчики):\r\n"
        )
        .to_owned();
        for (kind, counter) in KINDS.into_iter().zip(self.counters) {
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
        text.push_str(crate::tr!(
            "Future matching records only. Counts are not unique sessions, remote origin or successful desktop access. Delivery and loss coverage unknown.",
            "Только новые подходящие записи. Счётчики не означают уникальные сеансы, удалённый источник или успешный доступ к рабочему столу. Доставка и потери не подтверждены."
        ));
        text
    }

    fn complete_open(&self) -> bool {
        self.counters
            .iter()
            .all(|counter| counter.status == Status::Open)
    }

    pub(crate) fn unavailable() -> Self {
        Self {
            counters: [Counter {
                status: Status::Failed(None),
                count: 0,
            }; 5],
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
// five opaque integers identifies the five fixed native filters.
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
            .filter(|index| *index < KINDS.len())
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
    if let Some(state) = slot.as_mut() {
        if state.notify(context as usize, action, event) {
            // SAFETY: the live registration owns this signal. The same lock
            // protects reset and removes the registration before closing it.
            if unsafe { SetEvent(state.signal as HANDLE) } == 0 {
                state.snapshot = state.snapshot.interrupted();
            }
        }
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
    _handles: [Option<Handle>; 5],
    signal: Signal,
}

impl Live {
    pub(crate) fn open() -> io::Result<Self> {
        Self::open_mode(EvtSubscribeToFutureEvents)
    }

    fn open_mode(mode: u32) -> io::Result<Self> {
        // SAFETY: default security, unnamed non-inheritable manual-reset event.
        let signal = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if signal.is_null() {
            return Err(io::Error::last_os_error());
        }
        let signal = Signal(signal);
        let base = NEXT
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| {
                id.checked_add(KINDS.len())
            })
            .map_err(|_| io::Error::other("Terminal Services registration identity exhausted"))?;
        {
            let mut slot = SLOT
                .lock()
                .map_err(|_| io::Error::other("Terminal Services state poisoned"))?;
            if slot.is_some() {
                return Err(io::Error::other(
                    "Terminal Services registration already open",
                ));
            }
            *slot = Some(State {
                base,
                signal: signal.0 as usize,
                snapshot: Snapshot::default(),
            });
        }
        let registration = Registration(base);
        let mut handles: [Option<Handle>; 5] = std::array::from_fn(|_| None);
        for (index, kind) in KINDS.into_iter().enumerate() {
            let channel = wide(&kind.channel());
            let filter = wide(&kind.filter());
            {
                let mut slot = SLOT
                    .lock()
                    .map_err(|_| io::Error::other("Terminal Services state poisoned"))?;
                let state = slot
                    .as_mut()
                    .filter(|state| state.base == base)
                    .ok_or_else(|| io::Error::other("Terminal Services state unavailable"))?;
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
                    .map_err(|_| io::Error::other("Terminal Services state poisoned"))?;
                let state = slot
                    .as_mut()
                    .filter(|state| state.base == base)
                    .ok_or_else(|| io::Error::other("Terminal Services state unavailable"))?;
                let counter = &mut state.snapshot.counters[index];
                if counter.status == Status::Open {
                    counter.status = Status::Failed(code);
                }
            } else {
                handles[index] = Some(Handle(handle));
            }
        }
        Ok(Self {
            registration,
            _handles: handles,
            signal,
        })
    }

    pub(crate) fn signal_handle(&self) -> HANDLE {
        self.signal.0
    }

    pub(crate) fn sample(&self) -> io::Result<Snapshot> {
        let mut slot = SLOT
            .lock()
            .map_err(|_| io::Error::other("Terminal Services state poisoned"))?;
        let state = slot
            .as_mut()
            .filter(|state| state.base == self.registration.0)
            .ok_or_else(|| io::Error::other("Terminal Services state unavailable"))?;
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
            _ => Err(io::Error::other("unexpected Terminal Services wait result")),
        }
    }
}

pub(crate) fn run(seconds: u64) -> io::Result<()> {
    let live = Live::open()?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < deadline {
        let _ = live.sample()?;
        live.wait(deadline.saturating_duration_since(Instant::now()))?;
    }
    let snapshot = live.sample()?;
    println!("{}", snapshot.display());
    if snapshot.complete_open() {
        Ok(())
    } else {
        Err(io::Error::other(crate::tr!(
            "Terminal Services subscription incomplete",
            "Подписка Terminal Services неполная"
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
    }

    #[test]
    #[ignore = "read-only bounded hosted native replay fixture, not production replay"]
    fn native_terminal_subscription_delivery() {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        assert_eq!(
            std::env::var("TRIVZOR_CI_TERMINAL_SAMPLE").as_deref(),
            Ok("1")
        );
        // Test actual callback delivery from existing records only. The
        // standard production constructor always uses future-only mode.
        let deadline = Instant::now() + Duration::from_secs(8);
        let expected = KINDS.map(|kind| match sample_kind(kind, deadline) {
            Count::Exhausted(n) => n as u64,
            Count::Bounded => 8,
            other => panic!("read-only fixture sample unavailable: {other:?}"),
        });
        let live =
            Live::open_mode(windows_sys::Win32::System::EventLog::EvtSubscribeStartAtOldestRecord)
                .expect("native replay subscription");
        let deadline = Instant::now() + Duration::from_secs(10);
        let snapshot = loop {
            let sample = live.sample().expect("native replay counters");
            assert!(
                sample.complete_open(),
                "native replay interrupted: {sample:?}"
            );
            if sample
                .counters
                .iter()
                .zip(expected)
                .all(|(counter, n)| counter.count >= n)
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
        for (kind, (counter, n)) in KINDS
            .into_iter()
            .zip(snapshot.counters.into_iter().zip(expected))
        {
            if n == 0 {
                println!(
                    "Terminal Services {}: INCONCLUSIVE (no existing v0 records at query)",
                    kind.id
                );
            } else {
                println!(
                    "Terminal Services {}: native existing-record callback delivery >= {n}, observed {}",
                    kind.id, counter.count
                );
            }
        }
        let future = Live::open().expect("future-only subscription reopen");
        assert!(future.sample().unwrap().complete_open());
    }
}
