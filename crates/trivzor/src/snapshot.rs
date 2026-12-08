use std::{io, ptr};
use trivzor_core::{MAX_XML_BYTES, parse_event};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS};
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
    EvtRender, EvtRenderEventXml,
};

pub(crate) struct Handle(pub(crate) EVT_HANDLE);

pub(crate) const FILTER: &str = "*[System[(EventID=4624 or EventID=4625 or EventID=4778 or EventID=4779 or EventID=5140 or EventID=5145 or EventID=4719 or EventID=1100 or EventID=1101 or EventID=1102)]]";

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns one valid, nonzero Event Log handle.
        unsafe { EvtClose(self.0) };
    }
}

pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

pub(crate) fn render(event: &Handle) -> io::Result<String> {
    // SAFETY: the owned event stays live throughout the call.
    unsafe { render_raw(event.0) }
}

/// Render a borrowed native event without closing it.
///
/// # Safety
/// `event` must be a live event handle for the entire call.
pub(crate) unsafe fn render_raw(event: EVT_HANDLE) -> io::Result<String> {
    let (mut bytes, mut count) = (0, 0);
    // SAFETY: live event handle, valid writable counters; null zero-sized output buffer.
    let first = unsafe {
        EvtRender(
            0,
            event,
            EvtRenderEventXml,
            0,
            ptr::null_mut(),
            &mut bytes,
            &mut count,
        )
    };
    if first != 0 {
        return Err(io::Error::other("unexpected empty render"));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
        return Err(err);
    }
    if bytes < 2 || bytes as usize > MAX_XML_BYTES || bytes % 2 != 0 {
        return Err(io::Error::other("invalid or oversized event render"));
    }
    let mut buffer = vec![0u16; bytes as usize / 2];
    let capacity = bytes;
    // SAFETY: aligned UTF-16 allocation covers capacity bytes; counters and handle are valid.
    let ok = unsafe {
        EvtRender(
            0,
            event,
            EvtRenderEventXml,
            capacity,
            buffer.as_mut_ptr().cast(),
            &mut bytes,
            &mut count,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if bytes < 2 || bytes > capacity || bytes % 2 != 0 {
        return Err(io::Error::other("invalid render size"));
    }
    let used = bytes as usize / 2;
    if buffer[used - 1] != 0 {
        return Err(io::Error::other("missing XML terminator"));
    }
    String::from_utf16(&buffer[..used - 1]).map_err(io::Error::other)
}

pub fn run(quiet: bool) -> io::Result<()> {
    const LIMIT: usize = 128;
    let channel = wide("Security");
    let filter = wide(FILTER);
    // SAFETY: null session means local; UTF-16 strings remain alive across the call.
    let raw = unsafe {
        EvtQuery(
            0,
            channel.as_ptr(),
            filter.as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        )
    };
    if raw == 0 {
        return Err(io::Error::last_os_error());
    }
    let query = Handle(raw);
    println!("M0 read-only snapshot; not continuous monitoring; audit coverage unknown.");
    let mut examined = 0;
    let mut observed = 0;
    let mut rejected = 0;
    while examined < LIMIT {
        let (mut raw_event, mut returned) = (0, 0);
        // SAFETY: query is live; array length one and writable count; bounded timeout.
        let ok = unsafe { EvtNext(query.0, 1, &mut raw_event, 1000, 0, &mut returned) };
        if ok == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                break;
            }
            return Err(err);
        }
        if raw_event == 0 {
            return Err(io::Error::other("missing event handle"));
        }
        let event = Handle(raw_event);
        if returned != 1 {
            return Err(io::Error::other("unexpected event count"));
        }
        examined += 1;
        let xml = match render(&event) {
            Ok(xml) => xml,
            Err(_) => {
                rejected += 1;
                continue;
            }
        };
        match parse_event(&xml) {
            Ok(Some(item)) => {
                observed += 1;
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
            Ok(None) => {}
            Err(_) => rejected += 1,
        }
    }
    println!("examined={examined} observations={observed} rejected={rejected} limit={LIMIT}");
    if examined == LIMIT {
        println!("Snapshot limit reached; older matching events not examined.");
    }
    println!("Absence of observations is not proof of absence of activity.");
    if rejected != 0 {
        return Err(io::Error::other("one or more records could not be decoded"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};
    use trivzor_core::{Activity, AuditOutcome, Observation};
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_LOGON_FAILURE, ERROR_NO_SUCH_USER};
    use windows_sys::Win32::Security::{
        LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, LogonUserW,
    };

    fn find_fixture(marker: &str) -> io::Result<Option<Observation>> {
        let channel = wide("Security");
        let filter = wide(&format!(
            "*[System[EventID=4625] and EventData[Data[@Name='TargetUserName']='{marker}']]"
        ));
        // SAFETY: local query with validated fixture identifier and live UTF-16 buffers.
        let raw = unsafe {
            EvtQuery(
                0,
                channel.as_ptr(),
                filter.as_ptr(),
                EvtQueryChannelPath | EvtQueryReverseDirection,
            )
        };
        if raw == 0 {
            return Err(io::Error::last_os_error());
        }
        let query = Handle(raw);
        let (mut event, mut returned) = (0, 0);
        // SAFETY: query is live, output capacity is one event, timeout is bounded.
        let ok = unsafe { EvtNext(query.0, 1, &mut event, 1000, 0, &mut returned) };
        if ok == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                return Ok(None);
            }
            return Err(err);
        }
        if event == 0 {
            return Err(io::Error::other("missing fixture event handle"));
        }
        let event = Handle(event);
        if returned != 1 {
            return Err(io::Error::other("unexpected fixture event count"));
        }
        parse_event(&render(&event)?).map_err(|_| io::Error::other("fixture parse failed"))
    }

    // Sample existing records without creating audit-policy changes, stopping
    // Event Log, clearing logs or printing raw XML/actor identities.
    fn sample_metadata_records(id: u32, activity: Activity) -> io::Result<usize> {
        const LIMIT: usize = 8;
        let channel = wide("Security");
        let filter = wide(&format!("*[System[EventID={id}]]"));
        // SAFETY: local read-only query; live NUL-terminated numeric filter.
        let raw = unsafe {
            EvtQuery(
                0,
                channel.as_ptr(),
                filter.as_ptr(),
                EvtQueryChannelPath | EvtQueryReverseDirection,
            )
        };
        if raw == 0 {
            return Err(io::Error::last_os_error());
        }
        let query = Handle(raw);
        let mut count = 0;
        while count < LIMIT {
            let (mut raw_event, mut returned) = (0, 0);
            // SAFETY: live query, one writable event slot and bounded timeout.
            let ok = unsafe { EvtNext(query.0, 1, &mut raw_event, 1000, 0, &mut returned) };
            if ok == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                    break;
                }
                return Err(error);
            }
            if raw_event == 0 {
                return Err(io::Error::other("missing metadata record handle"));
            }
            let event = Handle(raw_event);
            if returned != 1 {
                return Err(io::Error::other("unexpected metadata record count"));
            }
            let item = parse_event(&render(&event)?)
                .map_err(|_| io::Error::other("metadata record schema rejected"))?
                .ok_or_else(|| io::Error::other("metadata record not classified"))?;
            assert_eq!(item.event_id, id);
            assert_eq!(item.activity, activity);
            assert_eq!(item.source_hint, trivzor_core::SourceHint::Unknown);
            assert_eq!(item.endpoint_hint, trivzor_core::EndpointHint::None);
            count += 1;
        }
        Ok(count)
    }

    #[test]
    #[ignore = "read-only sample on disposable hosted Windows CI only"]
    fn native_existing_monitoring_health_records() {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        assert_eq!(
            std::env::var("TRIVZOR_CI_HEALTH_SAMPLE").as_deref(),
            Ok("1")
        );
        for (id, activity) in [
            (4719, Activity::AuditPolicyChanged),
            (1100, Activity::EventLogShutdown),
            (1101, Activity::AuditEventsDropped),
            (1102, Activity::AuditLogCleared),
        ] {
            let count = sample_metadata_records(id, activity).expect("native health record query");
            if count == 0 {
                println!("Health event {id}: INCONCLUSIVE (no existing records)");
            } else {
                println!("Health event {id}: {count} existing records classified (bounded sample)");
            }
        }
    }

    #[test]
    #[ignore = "read-only sample on disposable hosted Windows CI only"]
    fn native_existing_session_lifecycle_records() {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        assert_eq!(
            std::env::var("TRIVZOR_CI_SESSION_RECORDS").as_deref(),
            Ok("1")
        );
        for (id, activity) in [
            (4778, Activity::SessionReconnected),
            (4779, Activity::SessionDisconnected),
        ] {
            let count = sample_metadata_records(id, activity).expect("native session record query");
            if count == 0 {
                println!("Session event {id}: INCONCLUSIVE (no existing records)");
            } else {
                println!(
                    "Session event {id}: {count} existing records classified (bounded sample)"
                );
            }
        }
    }

    fn assert_fixture_delivery(
        subscription: &crate::subscription::Subscription,
        marker: &str,
    ) -> Observation {
        assert!(
            marker.len() == 18
                && marker.starts_with("tz")
                && marker[2..].bytes().all(|b| b.is_ascii_hexdigit())
        );
        assert!(
            find_fixture(marker)
                .expect("fixture preflight query")
                .is_none(),
            "fixture already exists in audit log"
        );
        let username = wide(marker);
        let domain = wide(".");
        let password = wide("synthetic-fixture-only");
        let mut token = ptr::null_mut();
        // SAFETY: valid NUL-terminated inputs, writable token; local nonexistent fixture
        // account only, checked by the CI wrapper. No impersonation or account modification.
        let ok = unsafe {
            LogonUserW(
                username.as_ptr(),
                domain.as_ptr(),
                password.as_ptr(),
                LOGON32_LOGON_NETWORK,
                LOGON32_PROVIDER_DEFAULT,
                &mut token,
            )
        };
        let error = io::Error::last_os_error();
        if ok != 0 {
            // SAFETY: successful LogonUserW returned an owned token. Close without using it.
            unsafe { CloseHandle(token) };
            panic!("unexpected fixture authentication success");
        }
        assert!(
            matches!(
                error.raw_os_error().map(|value| value as u32),
                Some(ERROR_LOGON_FAILURE | ERROR_NO_SUCH_USER)
            ),
            "unexpected local authentication failure code"
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        let expected = loop {
            if let Some(item) = find_fixture(marker).expect("fixture read") {
                assert_eq!(item.event_id, 4625);
                assert_eq!(item.activity, Activity::NetworkLogonFailed);
                assert_eq!(item.audit_outcome, AuditOutcome::Failure);
                println!("controlled local network-logon failure observed and classified");
                break item;
            }
            assert!(
                Instant::now() < deadline,
                "no matching audit event; audit availability or event schema unresolved"
            );
            std::thread::sleep(Duration::from_millis(200));
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut received = 0u64;
        loop {
            assert!(
                Instant::now() < deadline,
                "matching live event unavailable; received={received}"
            );
            match subscription.poll().expect("live read") {
                crate::subscription::Read::Observed(item)
                    if item.record_id == expected.record_id =>
                {
                    assert_eq!(item, expected);
                    return item;
                }
                crate::subscription::Read::Empty => {
                    subscription
                        .wait(deadline.saturating_duration_since(Instant::now()))
                        .expect("live wait");
                }
                _ => received = received.saturating_add(1),
            }
        }
    }

    #[test]
    #[ignore = "explicitly authorized disposable Windows CI fixture only"]
    fn controlled_local_network_logon_failure() {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        let marker = std::env::var("TRIVZOR_CI_FIXTURE").expect("fixture name required");
        let recovery_marker =
            std::env::var("TRIVZOR_CI_RECOVERY_FIXTURE").expect("recovery fixture name required");
        assert_ne!(marker, recovery_marker);
        let subscription = crate::subscription::Subscription::open().expect("live subscription");
        let item = assert_fixture_delivery(&subscription, &marker);
        crate::ui::assert_live_observation(item);
        println!(
            "controlled local 4625 delivered through live subscription and native activity control"
        );
        crate::subscription::assert_fault_lifecycle(subscription, |reopened| {
            assert_fixture_delivery(reopened, &recovery_marker)
        });
    }
}
