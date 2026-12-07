use crate::snapshot::{FILTER, Handle, render, wide};
use std::time::{Duration, Instant};
use std::{io, ptr};
use trivzor_core::{Observation, parse_event};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NO_MORE_ITEMS, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::EventLog::{EvtNext, EvtSubscribe, EvtSubscribeToFutureEvents};
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

struct Signal(HANDLE);

impl Drop for Signal {
    fn drop(&mut self) {
        // SAFETY: owns a valid unnamed Win32 event handle.
        unsafe { CloseHandle(self.0) };
    }
}

// Declaration order ensures the subscription is closed before its signal.
pub(crate) struct Subscription {
    events: Handle,
    signal: Signal,
}

pub(crate) enum Read {
    Empty,
    Ignored,
    Observed(Observation),
}

impl Subscription {
    pub(crate) fn open() -> io::Result<Self> {
        // SAFETY: unnamed, non-inheritable manual-reset event; default security attributes.
        let signal = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if signal.is_null() {
            return Err(io::Error::last_os_error());
        }
        let signal = Signal(signal);
        let channel = wide("Security");
        let filter = wide(FILTER);
        // SAFETY: local pull subscription; signal outlives subscription, no callback or context.
        // UTF-16 inputs are NUL-terminated and live throughout the call.
        let events = unsafe {
            EvtSubscribe(
                0,
                signal.0,
                channel.as_ptr(),
                filter.as_ptr(),
                0,
                ptr::null(),
                None,
                EvtSubscribeToFutureEvents,
            )
        };
        if events == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            events: Handle(events),
            signal,
        })
    }

    // Borrow only for a same-thread wait; the subscription retains ownership.
    pub(crate) fn signal_handle(&self) -> HANDLE {
        self.signal.0
    }

    fn read_once(&self) -> io::Result<Read> {
        let (mut raw, mut returned) = (0, 0);
        // SAFETY: live subscription on its owning thread; one writable event slot and counter.
        // Read only after the service signals availability; a finite event wait is not
        // a hard wall-clock guarantee for the underlying RPC operation.
        let ok = unsafe { EvtNext(self.events.0, 1, &mut raw, 100, 0, &mut returned) };
        if ok == 0 {
            let error = io::Error::last_os_error();
            return match error.raw_os_error().map(|value| value as u32) {
                Some(ERROR_NO_MORE_ITEMS) => Ok(Read::Empty),
                _ => Err(io::Error::other(format!("EvtNext: {error}"))),
            };
        }
        if raw == 0 {
            return Err(io::Error::other("missing subscription event handle"));
        }
        let event = Handle(raw);
        if returned != 1 {
            return Err(io::Error::other("unexpected subscription event count"));
        }
        match parse_event(&render(&event)?) {
            Ok(Some(item)) => Ok(Read::Observed(item)),
            Ok(None) => Ok(Read::Ignored),
            Err(_) => Err(io::Error::other("live event could not be decoded")),
        }
    }

    pub(crate) fn poll(&self) -> io::Result<Read> {
        // SAFETY: live manual-reset event; zero-time wait checks readiness without blocking.
        match unsafe { WaitForSingleObject(self.signal.0, 0) } {
            WAIT_TIMEOUT => return Ok(Read::Empty),
            WAIT_OBJECT_0 => {}
            WAIT_FAILED => return Err(io::Error::last_os_error()),
            _ => return Err(io::Error::other("unexpected readiness wait result")),
        }
        match self.read_once()? {
            Read::Empty => {
                // SAFETY: owned live manual-reset event. Follow the documented pull sequence:
                // reset only after EvtNext reports ERROR_NO_MORE_ITEMS. Loss around this
                // boundary is unverified; do not claim uninterrupted coverage.
                if unsafe { ResetEvent(self.signal.0) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Read::Empty)
            }
            item => Ok(item),
        }
    }

    pub(crate) fn wait(&self, duration: Duration) -> io::Result<()> {
        let millis = duration.as_millis().clamp(1, u128::from(u32::MAX - 1)) as u32;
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
    println!("M0 live subscription; future matching events only; audit and loss coverage unknown.");
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut examined = 0u64;
    let mut observed = 0u64;
    while Instant::now() < deadline {
        match subscription.poll()? {
            Read::Empty => subscription.wait(deadline.saturating_duration_since(Instant::now()))?,
            Read::Ignored => examined = examined.saturating_add(1),
            Read::Observed(item) => {
                examined = examined.saturating_add(1);
                observed = observed.saturating_add(1);
                if !quiet {
                    println!(
                        "record={} event={} activity={:?} audit={:?} endpoint={:?} source={:?}",
                        item.record_id,
                        item.event_id,
                        item.activity,
                        item.audit_outcome,
                        item.endpoint_hint,
                        item.source_hint
                    );
                }
            }
        }
    }
    println!("live interval ended; examined={examined} observations={observed}; coverage unknown");
    Ok(())
}
