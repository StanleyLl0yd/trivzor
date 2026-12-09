use std::fmt::Write as _;
use std::time::{Duration, Instant};
use std::{io, ptr};
use trivzor_core::{
    DIAGNOSTIC_EVENT_IDS, DIAGNOSTIC_VERSIONS, MAX_XML_BYTES, Observation, ParseError, parse_event,
    rejection_metadata,
};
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

const SCAN_LIMIT: usize = 128;
const STARTUP_HISTORY_LIMIT: usize = 24;

const REASON_LABELS: [&str; 6] = [
    "render-native",
    "render-invalid",
    "oversize",
    "invalid-xml",
    "invalid-source",
    "missing-field",
];

fn parse_reason(error: ParseError) -> usize {
    match error {
        ParseError::Oversize => 2,
        ParseError::InvalidXml => 3,
        ParseError::InvalidSource => 4,
        ParseError::MissingField => 5,
    }
}

struct SampleStats {
    examined: usize,
    observed: usize,
    ignored: usize,
    rejected: usize,
    reasons: [usize; 6],
    metadata: [[[usize; 6]; 5]; 11],
    deadline_reached: bool,
}

impl SampleStats {
    fn reject(&mut self, reason: usize, event: usize, version: usize) {
        self.rejected += 1;
        self.reasons[reason] += 1;
        self.metadata[event][version][reason] += 1;
    }

    fn reason_summary(&self) -> String {
        REASON_LABELS
            .iter()
            .zip(self.reasons)
            .map(|(label, count)| format!("{label}={count}"))
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn append_rejection_details(&self, text: &mut String) {
        let _ = write!(text, "rejection reasons: {}\r\n", self.reason_summary());
        for (event, versions) in self.metadata.iter().enumerate() {
            for (version, reasons) in versions.iter().enumerate() {
                for (reason, count) in reasons.iter().enumerate() {
                    if *count != 0 {
                        let id = DIAGNOSTIC_EVENT_IDS
                            .get(event)
                            .map_or_else(|| "unknown".to_owned(), u32::to_string);
                        let _ = write!(
                            text,
                            "rejected event={id} version={} reason={} count={count}\r\n",
                            DIAGNOSTIC_VERSIONS[version], REASON_LABELS[reason]
                        );
                    }
                }
            }
        }
    }
}

fn scan(
    deadline: Option<Instant>,
    mut observe: impl FnMut(Observation),
) -> io::Result<SampleStats> {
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
    let mut stats = SampleStats {
        examined: 0,
        observed: 0,
        ignored: 0,
        rejected: 0,
        reasons: [0; 6],
        metadata: [[[0; 6]; 5]; 11],
        deadline_reached: false,
    };
    while stats.examined < SCAN_LIMIT {
        let timeout = match deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    stats.deadline_reached = true;
                    break;
                }
                remaining.as_millis().clamp(1, 1000) as u32
            }
            None => 1000,
        };
        let (mut raw_event, mut returned) = (0, 0);
        // SAFETY: query is live; array length one and writable count; bounded timeout.
        let ok = unsafe { EvtNext(query.0, 1, &mut raw_event, timeout, 0, &mut returned) };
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
        stats.examined += 1;
        let xml = match render(&event) {
            Ok(xml) => xml,
            Err(error) => {
                let reason = usize::from(error.raw_os_error().is_none());
                stats.reject(reason, DIAGNOSTIC_EVENT_IDS.len(), 4);
                continue;
            }
        };
        match parse_event(&xml) {
            Ok(Some(item)) => {
                stats.observed += 1;
                observe(item);
            }
            Ok(None) => stats.ignored += 1,
            Err(error) => {
                let (event, version) = rejection_metadata(&xml);
                stats.reject(parse_reason(error), event, version);
            }
        }
    }
    Ok(stats)
}

fn activity_label(
    language: crate::localization::Language,
    value: &trivzor_core::Activity,
) -> &'static str {
    use trivzor_core::Activity::*;
    let (en, ru) = match value {
        NetworkLogonSucceeded => ("NetworkLogonSucceeded", "Успешный сетевой вход"),
        NetworkLogonFailed => ("NetworkLogonFailed", "Неудачный сетевой вход"),
        RemoteInteractiveLogonSucceeded => (
            "RemoteInteractiveLogonSucceeded",
            "Успешный удалённый интерактивный вход",
        ),
        RemoteInteractiveLogonFailed => (
            "RemoteInteractiveLogonFailed",
            "Неудачный удалённый интерактивный вход",
        ),
        ShareAuditEvent => ("ShareAuditEvent", "Событие аудита общего ресурса"),
        ShareAccessCheck => ("ShareAccessCheck", "Проверка доступа к общему ресурсу"),
        SessionReconnected => ("SessionReconnected", "Повторное подключение сеанса"),
        SessionDisconnected => ("SessionDisconnected", "Отключение сеанса"),
        AuditPolicyChanged => ("AuditPolicyChanged", "Изменение политики аудита"),
        AuditLogCleared => ("AuditLogCleared", "Очистка журнала аудита"),
        AuditEventsDropped => ("AuditEventsDropped", "Потеря событий аудита"),
        EventLogShutdown => ("EventLogShutdown", "Остановка службы журнала событий"),
    };
    language.text(en, ru)
}

fn observation_text(language: crate::localization::Language, item: &Observation) -> String {
    use trivzor_core::{AuditOutcome, EndpointHint, SourceHint};
    let activity = activity_label(language, &item.activity);
    let audit = match item.audit_outcome {
        AuditOutcome::Success => language.text("Success", "Успех"),
        AuditOutcome::Failure => language.text("Failure", "Отказ"),
        AuditOutcome::Unknown => language.text("Unknown", "Неизвестно"),
    };
    let endpoint = match item.endpoint_hint {
        EndpointHint::RemoteRegistryPipe => {
            language.text("RemoteRegistryPipe", "Канал Remote Registry")
        }
        EndpointHint::LegacyEventLogPipe => language.text("LegacyEventLogPipe", "Канал Event Log"),
        EndpointHint::None => language.text("None", "Нет данных"),
    };
    let source = match item.source_hint {
        SourceHint::Loopback => language.text("Loopback", "Loopback"),
        SourceHint::NonLoopbackAddress => language.text("NonLoopbackAddress", "Адрес вне loopback"),
        SourceHint::Unknown => language.text("Unknown", "Неизвестно"),
    };
    format!(
        "#{}  {} {}  {} | {}: {}\r\n  {}: {} | {}: {} | {}: {}\r\n",
        item.record_id,
        language.text("Event", "Событие"),
        item.event_id,
        activity,
        language.text("Logged (UTC)", "Записано (UTC)"),
        item.logged_utc.as_ref().map_or(
            language.text("Unknown", "Неизвестно"),
            trivzor_core::LoggedUtc::as_str
        ),
        language.text("Audit", "Аудит"),
        audit,
        language.text("Endpoint", "Конечная точка"),
        endpoint,
        language.text("Source", "Признак источника"),
        source,
    )
}

pub(crate) fn append_ui_observation(text: &mut String, item: &Observation) {
    text.push_str(&observation_text(crate::localization::current(), item));
}

pub(crate) fn startup_history_display() -> crate::localization::Localized {
    let mut entries = Vec::with_capacity(STARTUP_HISTORY_LIMIT);
    // Keep this sample independent of the live subscription. It is not a
    // replay or recovery operation and can overlap future observations.
    let result = scan(Some(Instant::now() + Duration::from_secs(8)), |item| {
        if entries.len() < STARTUP_HISTORY_LIMIT {
            entries.push(item);
        }
    });
    let stats = match result {
        Ok(value) => value,
        Err(error) => {
            return crate::localized!(
                "Startup history unavailable ({error}). Coverage unknown.",
                "История при запуске недоступна ({error}). Покрытие неизвестно."
            );
        }
    };
    let retained = entries.len();
    crate::localization::Localized::render(|| {
        let mut text = crate::trf!(
            "Examined: {} | Observations: {} | Rejected: {} | Displayed: {} / {}\r\n",
            "Проверено: {} | Наблюдений: {} | Отклонено: {} | Показано: {} / {}\r\n",
            stats.examined,
            stats.observed,
            stats.rejected,
            retained,
            STARTUP_HISTORY_LIMIT
        );
        if stats.deadline_reached || stats.rejected != 0 {
            text.push_str(crate::tr!(
                "Incomplete sample: time bound or undecodable records.\r\n",
                "Неполная выборка: достигнут лимит времени или есть нераспознанные записи.\r\n"
            ));
        }
        text.push_str(&crate::trf!(
            "Ignored: {}\r\n",
            "Пропущено: {}\r\n",
            stats.ignored
        ));
        if stats.rejected != 0 {
            stats.append_rejection_details(&mut text);
        }
        if stats.examined == SCAN_LIMIT || stats.observed > retained {
            text.push_str(crate::tr!(
                "Bounded sample: older matching records may not be displayed.\r\n",
                "Ограниченная выборка: более ранние подходящие записи могут не отображаться.\r\n"
            ));
        }
        if retained == 0 {
            text.push_str(crate::tr!(
                "No matching observations in sample; coverage unknown.\r\n",
                "В выборке нет подходящих наблюдений; покрытие неизвестно.\r\n"
            ));
        }
        for item in &entries {
            append_ui_observation(&mut text, item);
        }
        text
    })
}

pub fn run(quiet: bool) -> io::Result<()> {
    println!(
        "{}",
        crate::tr!(
            "M0 read-only snapshot; not continuous monitoring; audit coverage unknown.",
            "M0: выборка только для чтения; не непрерывный мониторинг. Покрытие аудита неизвестно."
        )
    );
    let stats = scan(None, |item| {
        if !quiet && crate::localization::current() == crate::localization::Language::Russian {
            print!(
                "{}",
                observation_text(crate::localization::current(), &item)
            );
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
    })?;
    let russian_human =
        !quiet && crate::localization::current() == crate::localization::Language::Russian;
    if russian_human {
        println!(
            "Проверено: {} | Наблюдений: {} | Отклонено: {} | Лимит: {SCAN_LIMIT}",
            stats.examined, stats.observed, stats.rejected
        );
    } else {
        println!(
            "examined={} observations={} rejected={} limit={SCAN_LIMIT}",
            stats.examined, stats.observed, stats.rejected
        );
    }
    if stats.examined == SCAN_LIMIT {
        println!(
            "{}",
            crate::tr!(
                "Snapshot limit reached; older matching events not examined.",
                "Достигнут лимит выборки; более ранние подходящие записи не проверены."
            )
        );
    }
    if russian_human {
        println!("Пропущено: {}", stats.ignored);
    } else {
        println!("ignored={}", stats.ignored);
    }
    let mut details = String::new();
    stats.append_rejection_details(&mut details);
    print!("{details}");
    println!(
        "{}",
        crate::tr!(
            "Absence of observations is not proof of absence of activity.",
            "Отсутствие наблюдений не доказывает отсутствие активности."
        )
    );
    if stats.rejected != 0 {
        return Err(io::Error::other(crate::tr!(
            "one or more records could not be decoded",
            "не удалось распознать одну или несколько записей"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn localized_observation_retains_ids_and_distinguishes_hints() {
        let item = Observation {
            record_id: 42,
            event_id: 4624,
            logged_utc: trivzor_core::LoggedUtc::parse("2026-12-09T12:34:56.1234567Z"),
            activity: trivzor_core::Activity::NetworkLogonSucceeded,
            audit_outcome: trivzor_core::AuditOutcome::Success,
            endpoint_hint: trivzor_core::EndpointHint::None,
            source_hint: trivzor_core::SourceHint::NonLoopbackAddress,
        };
        let english = observation_text(crate::localization::Language::English, &item);
        let russian = observation_text(crate::localization::Language::Russian, &item);
        assert!(english.contains("#42  Event 4624  NetworkLogonSucceeded"));
        assert!(russian.contains("#42  Событие 4624  Успешный сетевой вход"));
        assert!(russian.contains("Адрес вне loopback"));
        assert!(english.contains("Logged (UTC): 2026-12-09T12:34:56Z"));
        assert!(russian.contains("Записано (UTC): 2026-12-09T12:34:56Z"));
        assert!(!russian.contains("Удалённый хост"));
    }

    #[test]
    fn rejection_diagnostics_are_fixed_aggregate_buckets() {
        let mut stats = SampleStats {
            examined: 128,
            observed: 20,
            ignored: 50,
            rejected: 0,
            reasons: [0; 6],
            metadata: [[[0; 6]; 5]; 11],
            deadline_reached: false,
        };
        for _ in 0..57 {
            stats.reject(parse_reason(ParseError::InvalidSource), 0, 2);
        }
        stats.reject(0, DIAGNOSTIC_EVENT_IDS.len(), 4);
        assert_eq!(
            stats.examined,
            stats.observed + stats.ignored + stats.rejected
        );
        assert_eq!(stats.rejected, stats.reasons.iter().sum::<usize>());
        let mut details = String::new();
        stats.append_rejection_details(&mut details);
        assert!(details.contains("rejected event=4624 version=2 reason=invalid-source count=57"));
        assert!(
            details.contains("rejected event=unknown version=unknown reason=render-native count=1")
        );
        assert!(!details.contains("count=0"));
    }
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
                assert!(
                    item.logged_utc.is_some(),
                    "native UTC record timestamp not decoded"
                );
                println!(
                    "controlled local network-logon failure observed and classified; UTC record timestamp decoded"
                );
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
