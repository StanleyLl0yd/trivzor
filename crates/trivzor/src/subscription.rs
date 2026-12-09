use crate::snapshot::{FILTER, Handle, render_raw, wide};
use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use std::{io, ptr};
use trivzor_core::{Observation, ParseError, parse_event};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_PRIVILEGE_NOT_HELD, HANDLE, WAIT_FAILED, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EVT_SUBSCRIBE_NOTIFY_ACTION, EvtSubscribe, EvtSubscribeActionDeliver,
    EvtSubscribeActionError, EvtSubscribeStrict, EvtSubscribeToFutureEvents,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, ResetEvent, SetEvent, WaitForSingleObject,
};

const QUEUE_LIMIT: usize = 256;
static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
// One M0 subscription per process. Context is an opaque nonreused integer,
// not a pointer to Rust memory. Late callbacks never dereference freed state.
static SLOT: Mutex<Option<State>> = Mutex::new(None);

struct Signal(HANDLE);

impl Drop for Signal {
    fn drop(&mut self) {
        // SAFETY: owns a valid unnamed Win32 event handle.
        unsafe { CloseHandle(self.0) };
    }
}

pub(crate) enum Read {
    Empty,
    Ignored,
    Rejected(ParseError),
    Observed(Observation),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    Native(u32),
    Decode,
    Overflow,
    Signal,
    CallbackPanic,
    UnexpectedAction,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "subscription incomplete: {self:?}")
    }
}

impl std::error::Error for Failure {}

pub(crate) fn permission_failure(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::PermissionDenied
        || error.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD as i32)
        || error
            .get_ref()
            .and_then(|source| source.downcast_ref::<Failure>())
            .is_some_and(|failure| {
                matches!(
                    failure,
                    Failure::Native(ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD)
                )
            })
}

struct State {
    id: usize,
    signal: usize,
    queue: VecDeque<Read>,
    failure: Option<Failure>,
}

impl State {
    fn new(id: usize, signal: usize) -> Self {
        Self {
            id,
            signal,
            queue: VecDeque::with_capacity(QUEUE_LIMIT),
            failure: None,
        }
    }

    fn fail(&mut self, failure: Failure) {
        if self.failure.is_none() {
            self.failure = Some(failure);
        }
    }

    fn enqueue(&mut self, item: Read) {
        if self.failure.is_some() {
            return;
        }
        if self.queue.len() == QUEUE_LIMIT {
            self.fail(Failure::Overflow);
        } else {
            self.queue.push_back(item);
        }
    }
}

fn publish(id: usize, result: Result<Read, Failure>) {
    let mut slot = SLOT.lock().unwrap_or_else(|error| error.into_inner());
    let Some(state) = slot.as_mut().filter(|state| state.id == id) else {
        return;
    };
    match result {
        Ok(item) => state.enqueue(item),
        Err(error) => state.fail(error),
    }
    // SAFETY: the registration owns access to this still-live signal. Its
    // removal and consumer reset use this same lock, preventing use after close
    // and lost wakeups at the queue-empty boundary.
    if unsafe { SetEvent(state.signal as HANDLE) } == 0 {
        state.fail(Failure::Signal);
    }
}

unsafe extern "system" fn callback(
    action: EVT_SUBSCRIBE_NOTIFY_ACTION,
    context: *const c_void,
    event: EVT_HANDLE,
) -> u32 {
    let id = context as usize;
    let result = std::panic::catch_unwind(|| {
        if action == EvtSubscribeActionError {
            return Err(Failure::Native(event as u32));
        }
        if action != EvtSubscribeActionDeliver || event == 0 {
            return Err(Failure::UnexpectedAction);
        }
        // SAFETY: the service lends the event handle for this callback only.
        // Never close it, store it, or let its raw XML escape the callback.
        let xml = unsafe { render_raw(event) }.map_err(|_| Failure::Decode)?;
        match parse_event(&xml) {
            Ok(Some(item)) => Ok(Read::Observed(item)),
            Ok(None) => Ok(Read::Ignored),
            Err(error) => Ok(Read::Rejected(error)),
        }
    });
    publish(id, result.unwrap_or(Err(Failure::CallbackPanic)));
    // Windows ignores the return code; health is delivered through the queue state.
    0
}

struct Registration(usize);

impl Drop for Registration {
    fn drop(&mut self) {
        let mut slot = SLOT.lock().unwrap_or_else(|error| error.into_inner());
        if slot.as_ref().is_some_and(|state| state.id == self.0) {
            *slot = None;
        }
    }
}

// Drop registration before closing native subscription, then close signal.
// No lock is held across EvtSubscribe/EvtClose. A late callback's integer
// context cannot refer to a subsequently registered subscription.
pub(crate) struct Subscription {
    registration: Registration,
    _events: Handle,
    signal: Signal,
}

impl Subscription {
    pub(crate) fn open() -> io::Result<Self> {
        // SAFETY: unnamed, non-inheritable manual-reset event; default security attributes.
        let signal = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if signal.is_null() {
            return Err(io::Error::last_os_error());
        }
        let signal = Signal(signal);
        let id = loop {
            let current = NEXT_ID.load(Ordering::Relaxed);
            let next = current
                .checked_add(1)
                .ok_or_else(|| io::Error::other("subscription identity exhausted"))?;
            if NEXT_ID
                .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                break current;
            }
        };
        {
            let mut slot = SLOT
                .lock()
                .map_err(|_| io::Error::other("subscription state poisoned"))?;
            if slot.is_some() {
                return Err(io::Error::other("subscription already open"));
            }
            *slot = Some(State::new(id, signal.0 as usize));
        }
        let registration = Registration(id);
        let channel = wide("Security");
        let filter = wide(FILTER);
        // SAFETY: local push subscription; static callback, opaque integer context,
        // valid NUL-terminated buffers. Callback events are borrowed only.
        let events = unsafe {
            EvtSubscribe(
                0,
                ptr::null_mut(),
                channel.as_ptr(),
                filter.as_ptr(),
                0,
                id as *const c_void,
                Some(callback),
                EvtSubscribeToFutureEvents | EvtSubscribeStrict,
            )
        };
        if events == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            registration,
            _events: Handle(events),
            signal,
        })
    }

    pub(crate) fn signal_handle(&self) -> HANDLE {
        self.signal.0
    }

    pub(crate) fn poll(&self) -> io::Result<Read> {
        let mut slot = SLOT
            .lock()
            .map_err(|_| io::Error::other("subscription state poisoned"))?;
        let state = slot
            .as_mut()
            .filter(|state| state.id == self.registration.0)
            .ok_or_else(|| io::Error::other("subscription state unavailable"))?;
        if let Some(failure) = state.failure {
            return Err(io::Error::other(failure));
        }
        if let Some(item) = state.queue.pop_front() {
            return Ok(item);
        }
        // SAFETY: live owned signal; all callback enqueue/signaling uses the same
        // lock. A new producer cannot race this empty-queue reset.
        if unsafe { ResetEvent(self.signal.0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Read::Empty)
    }

    // Atomically stop accepting callbacks and inspect the last registered state.
    // In-flight callbacks that have not published by this cutoff are outside the
    // observed interval; this is not a completeness or delivery guarantee.
    pub(crate) fn finish(self) -> io::Result<usize> {
        let state = {
            let mut slot = SLOT
                .lock()
                .map_err(|_| io::Error::other("subscription state poisoned"))?;
            if !slot
                .as_ref()
                .is_some_and(|state| state.id == self.registration.0)
            {
                return Err(io::Error::other("subscription state unavailable"));
            }
            slot.take().expect("checked registration")
        };
        if let Some(failure) = state.failure {
            return Err(io::Error::other(failure));
        }
        Ok(state.queue.len())
    }

    pub(crate) fn wait(&self, duration: Duration) -> io::Result<()> {
        // Low-frequency health check even if signaling itself fails.
        let millis = duration.as_millis().clamp(1, 2000) as u32;
        // SAFETY: owned live signal; finite timeout.
        match unsafe { WaitForSingleObject(self.signal.0, millis) } {
            WAIT_OBJECT_0 | WAIT_TIMEOUT => Ok(()),
            WAIT_FAILED => Err(io::Error::last_os_error()),
            _ => Err(io::Error::other("unexpected subscription wait result")),
        }
    }
}

pub(crate) fn run(seconds: u64, quiet: bool) -> io::Result<()> {
    let subscription = Subscription::open()?;
    println!(
        "{}",
        crate::tr!(
            "M0 live subscription; future matching events only; audit and loss coverage unknown.",
            "M0: текущая подписка; только новые подходящие события. Покрытие аудита и потери неизвестны."
        )
    );
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut examined = 0u64;
    let mut observed = 0u64;
    let mut rejected = 0u64;
    while Instant::now() < deadline {
        match subscription.poll()? {
            Read::Empty => subscription.wait(deadline.saturating_duration_since(Instant::now()))?,
            Read::Ignored => examined = examined.saturating_add(1),
            Read::Rejected(_) => {
                examined = examined.saturating_add(1);
                rejected = rejected.saturating_add(1);
            }
            Read::Observed(item) => {
                examined = examined.saturating_add(1);
                observed = observed.saturating_add(1);
                if !quiet
                    && crate::localization::current() == crate::localization::Language::Russian
                {
                    let mut text = String::new();
                    crate::snapshot::append_ui_observation(&mut text, &item);
                    print!("{text}");
                } else if !quiet {
                    println!(
                        "record={} event={} activity={:?} audit={:?} endpoint={:?} source={:?} logged_utc={}",
                        item.record_id,
                        item.event_id,
                        item.activity,
                        item.audit_outcome,
                        item.endpoint_hint,
                        item.source_hint,
                        item.logged_utc
                            .as_ref()
                            .map_or("unknown", trivzor_core::LoggedUtc::as_str)
                    );
                }
            }
        }
    }
    let pending = subscription.finish()?;
    if !quiet && crate::localization::current() == crate::localization::Language::Russian {
        println!(
            "Интервал завершён; проверено: {examined}; наблюдений: {observed}; отклонено: {rejected}; осталось необработанных: {pending}; покрытие неизвестно"
        );
    } else {
        println!(
            "live interval ended; examined={examined} observations={observed}; rejected={rejected}; pending at cutoff={pending}; coverage unknown"
        );
    }
    if pending != 0 || rejected != 0 {
        return Err(io::Error::other(crate::tr!(
            "interval incomplete: rejected or unprocessed records",
            "Интервал неполный: есть отклонённые или необработанные записи"
        )));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn assert_fault_lifecycle(
    subscription: Subscription,
    after_reopen: impl FnOnce(&Subscription) -> Observation,
) {
    use windows_sys::Win32::Foundation::ERROR_EVT_QUERY_RESULT_STALE;

    let old_id = subscription.registration.0;
    // SAFETY: synthetic error action uses an integer error code, not an event
    // handle. This exercises the callback's error branch without clearing logs.
    unsafe {
        callback(
            EvtSubscribeActionError,
            old_id as *const c_void,
            ERROR_EVT_QUERY_RESULT_STALE as EVT_HANDLE,
        )
    };
    // SAFETY: the subscription owns this still-live event; zero-time wait.
    assert_eq!(
        unsafe { WaitForSingleObject(subscription.signal_handle(), 0) },
        WAIT_OBJECT_0
    );
    let expected = format!("Native({ERROR_EVT_QUERY_RESULT_STALE})");
    // A terminal error must be visible even when the interval ends before poll.
    assert!(matches!(subscription.poll(), Err(error) if error.to_string().contains(&expected)));
    assert!(matches!(subscription.finish(), Err(error) if error.to_string().contains(&expected)));

    let reopened = Subscription::open().expect("reopen after injected callback error");
    let new_id = reopened.registration.0;
    assert_ne!(old_id, new_id);
    publish(old_id, Err(Failure::Decode));
    // Old registration cannot poison a new one. Do not assume the real channel
    // is idle: unrelated valid events may arrive during this experiment.
    assert!(
        reopened.poll().is_ok(),
        "stale context affected new subscription"
    );
    for _ in 0..=QUEUE_LIMIT {
        publish(new_id, Ok(Read::Ignored));
    }
    publish(new_id, Err(Failure::Decode));
    // First terminal failure is retained, no delivery after overflow.
    assert!(matches!(reopened.poll(), Err(error) if error.to_string().contains("Overflow")));
    assert!(matches!(reopened.finish(), Err(error) if error.to_string().contains("Overflow")));

    let fresh = Subscription::open().expect("reopen after injected overflow");
    assert_ne!(fresh.registration.0, new_id);
    assert!(fresh.poll().is_ok());
    publish(fresh.registration.0, Ok(Read::Ignored));
    assert!(fresh.finish().expect("pending at cutoff") >= 1);
    println!("injected callback error, overflow, cutoff health and registration isolation passed");

    let sensor = Subscription::open().expect("recovery fixture subscription");
    publish(sensor.registration.0, Err(Failure::Decode));
    crate::ui::assert_native_recovery(sensor, after_reopen);
}

#[cfg(test)]
mod tests {
    #[test]
    fn permission_errors_keep_native_callback_identity() {
        for code in [super::ERROR_ACCESS_DENIED, super::ERROR_PRIVILEGE_NOT_HELD] {
            let error = std::io::Error::other(super::Failure::Native(code));
            assert!(super::permission_failure(&error));
            assert!(error.to_string().contains(&format!("Native({code})")));
            assert!(super::permission_failure(
                &std::io::Error::from_raw_os_error(code as i32,)
            ));
        }
        let error = std::io::Error::other(super::Failure::Decode);
        assert!(!super::permission_failure(&error));
    }

    use super::*;

    #[test]
    fn parser_rejection_does_not_poison_queue() {
        let mut state = State::new(1, 0);
        state.enqueue(Read::Rejected(ParseError::InvalidSource));
        state.enqueue(Read::Ignored);
        assert!(matches!(
            state.queue.pop_front(),
            Some(Read::Rejected(ParseError::InvalidSource))
        ));
        assert!(matches!(state.queue.pop_front(), Some(Read::Ignored)));
        assert_eq!(state.failure, None);
    }

    #[test]
    fn queue_overflow_is_terminal_and_bounded() {
        let mut state = State::new(1, 0);
        for _ in 0..QUEUE_LIMIT {
            state.enqueue(Read::Ignored);
        }
        assert_eq!(state.queue.len(), QUEUE_LIMIT);
        assert_eq!(state.failure, None);
        state.enqueue(Read::Ignored);
        assert_eq!(state.failure, Some(Failure::Overflow));
        state.queue.pop_front();
        state.enqueue(Read::Ignored);
        assert_eq!(state.queue.len(), QUEUE_LIMIT - 1);
    }
}
