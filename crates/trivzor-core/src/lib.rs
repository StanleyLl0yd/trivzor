#![forbid(unsafe_code)]

const NS: &str = "http://schemas.microsoft.com/win/2004/08/events/event";
pub const MAX_XML_BYTES: usize = 256 * 1024;
const MAX_XML_NODES: u32 = 4096;

#[derive(Debug, PartialEq, Eq)]
pub enum Activity {
    NetworkLogonSucceeded,
    NetworkLogonFailed,
    RemoteInteractiveLogonSucceeded,
    RemoteInteractiveLogonFailed,
    ShareAuditEvent,
    ShareAccessCheck,
    SessionReconnected,
    SessionDisconnected,
    AuditPolicyChanged,
    AuditLogCleared,
    AuditEventsDropped,
    EventLogShutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    Success,
    Failure,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointHint {
    RemoteRegistryPipe,
    LegacyEventLogPipe,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceHint {
    Loopback,
    NonLoopbackAddress,
    Unknown,
}

/// Validated UTC log-record time, truncated to seconds. Not action time,
/// receipt time, a trusted clock, or an attribution/correlation guarantee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoggedUtc([u8; 20]);

impl LoggedUtc {
    pub fn parse(value: &str) -> Option<Self> {
        let bytes = value.as_bytes();
        // Windows UTC rendering: YYYY-MM-DDTHH:MM:SS[.fraction]Z.
        // Unsupported representations remain unknown. Never retain raw input.
        if !(20..=30).contains(&bytes.len())
            || bytes.last() != Some(&b'Z')
            || bytes[4] != b'-'
            || bytes[7] != b'-'
            || bytes[10] != b'T'
            || bytes[13] != b':'
            || bytes[16] != b':'
        {
            return None;
        }
        if bytes.len() != 20
            && (bytes.len() < 22
                || bytes[19] != b'.'
                || !bytes[20..bytes.len() - 1].iter().all(u8::is_ascii_digit))
        {
            return None;
        }
        let number = |start: usize, end: usize| {
            bytes[start..end].iter().try_fold(0u32, |value, digit| {
                digit
                    .is_ascii_digit()
                    .then(|| value * 10 + u32::from(*digit - b'0'))
            })
        };
        let year = number(0, 4)?;
        let month = number(5, 7)?;
        let day = number(8, 10)?;
        let hour = number(11, 13)?;
        let minute = number(14, 16)?;
        let second = number(17, 19)?;
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return None,
        };
        if year == 0 || day == 0 || day > days || hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        let mut canonical = [b'Z'; 20];
        canonical[..19].copy_from_slice(&bytes[..19]);
        Some(Self(canonical))
    }

    pub fn as_str(&self) -> &str {
        // Only validated ASCII digits and fixed delimiters can enter this type.
        std::str::from_utf8(&self.0).expect("validated UTC timestamp")
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Observation {
    pub record_id: u64,
    pub event_id: u32,
    pub logged_utc: Option<LoggedUtc>,
    pub activity: Activity,
    pub audit_outcome: AuditOutcome,
    pub endpoint_hint: EndpointHint,
    pub source_hint: SourceHint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    Oversize,
    InvalidXml,
    InvalidSource,
    MissingField,
}

fn child<'a, 'input>(
    node: roxmltree::Node<'a, 'input>,
    name: &str,
) -> Option<roxmltree::Node<'a, 'input>> {
    let mut matches = node.children().filter(|n| n.has_tag_name((NS, name)));
    let first = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(first)
}

fn leaf_text<'a, 'input>(node: roxmltree::Node<'a, 'input>) -> Option<&'a str> {
    let mut children = node.children();
    let value = children.next()?;
    if !value.is_text() || children.next().is_some() {
        return None;
    }
    value.text()
}

fn data_value<'a, 'input>(root: roxmltree::Node<'a, 'input>, name: &str) -> Option<&'a str> {
    let data = child(root, "EventData")?;
    let mut matches = data
        .children()
        .filter(|n| n.has_tag_name((NS, "Data")) && n.attribute("Name") == Some(name));
    let first = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    leaf_text(first)
}

fn audit_outcome(system: roxmltree::Node<'_, '_>) -> AuditOutcome {
    let bits = child(system, "Keywords")
        .and_then(leaf_text)
        .and_then(|s| s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")))
        .and_then(|s| u64::from_str_radix(s, 16).ok());
    // Standard security-audit keywords, not the result of a later RPC operation.
    match bits.map(|b| b & 0x0030_0000_0000_0000) {
        Some(0x0020_0000_0000_0000) => AuditOutcome::Success,
        Some(0x0010_0000_0000_0000) => AuditOutcome::Failure,
        _ => AuditOutcome::Unknown,
    }
}

fn endpoint_hint(root: roxmltree::Node<'_, '_>, event_id: u32) -> EndpointHint {
    if event_id != 5145 {
        return EndpointHint::None;
    }
    let Some(share) = data_value(root, "ShareName") else {
        return EndpointHint::None;
    };
    if !share.eq_ignore_ascii_case(r"\\*\IPC$") {
        return EndpointHint::None;
    }
    match data_value(root, "RelativeTargetName") {
        Some(name) if name.eq_ignore_ascii_case("winreg") => EndpointHint::RemoteRegistryPipe,
        Some(name) if name.eq_ignore_ascii_case("eventlog") => EndpointHint::LegacyEventLogPipe,
        _ => EndpointHint::None,
    }
}

fn source_hint(root: roxmltree::Node<'_, '_>) -> SourceHint {
    let Some(ip) = data_value(root, "IpAddress").and_then(|s| s.parse::<std::net::IpAddr>().ok())
    else {
        return SourceHint::Unknown;
    };
    let ip = ip.to_canonical();
    if ip.is_loopback() {
        SourceHint::Loopback
    } else if ip.is_unspecified() || ip.is_multicast() {
        SourceHint::Unknown
    } else {
        SourceHint::NonLoopbackAddress
    }
}

/// Bounded diagnostic classification only; never used to accept a record.
/// Indices are into the fixed public event ID and version bucket lists.
pub const DIAGNOSTIC_EVENT_IDS: [u32; 10] =
    [4624, 4625, 4778, 4779, 5140, 5145, 4719, 1100, 1101, 1102];
pub const DIAGNOSTIC_VERSIONS: [&str; 5] = ["0", "1", "2", "other", "unknown"];

pub fn rejection_metadata(xml: &str) -> (usize, usize) {
    let unknown = (DIAGNOSTIC_EVENT_IDS.len(), 4);
    if xml.len() > MAX_XML_BYTES {
        return unknown;
    }
    let options = roxmltree::ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_XML_NODES,
    };
    let Ok(doc) = roxmltree::Document::parse_with_options(xml, options) else {
        return unknown;
    };
    let root = doc.root_element();
    if !root.has_tag_name((NS, "Event")) {
        return unknown;
    }
    let Some(system) = child(root, "System") else {
        return unknown;
    };
    if child(system, "Channel").and_then(leaf_text) != Some("Security") {
        return unknown;
    }
    let Some(id) = child(system, "EventID")
        .and_then(leaf_text)
        .and_then(|s| s.parse::<u32>().ok())
    else {
        return unknown;
    };
    let Some(index) = DIAGNOSTIC_EVENT_IDS.iter().position(|known| *known == id) else {
        return unknown;
    };
    let version = match child(system, "Version").and_then(leaf_text) {
        Some("0") => 0,
        Some("1") => 1,
        Some("2") => 2,
        Some(value) if value.parse::<u8>().is_ok() => 3,
        _ => 4,
    };
    (index, version)
}

pub fn parse_event(xml: &str) -> Result<Option<Observation>, ParseError> {
    if xml.len() > MAX_XML_BYTES {
        return Err(ParseError::Oversize);
    }
    let options = roxmltree::ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_XML_NODES,
    };
    let doc = roxmltree::Document::parse_with_options(xml, options)
        .map_err(|_| ParseError::InvalidXml)?;
    let root = doc.root_element();
    if !root.has_tag_name((NS, "Event")) {
        return Err(ParseError::InvalidSource);
    }
    let system = child(root, "System").ok_or(ParseError::MissingField)?;
    let provider = child(system, "Provider").ok_or(ParseError::MissingField)?;
    if child(system, "Channel").and_then(leaf_text) != Some("Security") {
        return Err(ParseError::InvalidSource);
    }
    let event_id = child(system, "EventID")
        .and_then(leaf_text)
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or(ParseError::MissingField)?;
    let eventlog_health = matches!(event_id, 1100..=1102);
    let expected_provider = if eventlog_health {
        "Microsoft-Windows-Eventlog"
    } else {
        "Microsoft-Windows-Security-Auditing"
    };
    if provider.attribute("Name") != Some(expected_provider) {
        return Err(ParseError::InvalidSource);
    }
    // Health and session lifecycle records require exact GUID and known version.
    // 1102 and 4719 v1 add fields deliberately not consumed here.
    let health = eventlog_health || event_id == 4719;
    let session_lifecycle = matches!(event_id, 4778 | 4779);
    if health || session_lifecycle {
        let expected_guid = if eventlog_health {
            "{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}"
        } else {
            "{54849625-5478-4994-a5ba-3e3b0328c30d}"
        };
        if !provider
            .attribute("Guid")
            .is_some_and(|guid| guid.eq_ignore_ascii_case(expected_guid))
        {
            return Err(ParseError::InvalidSource);
        }
        let version = child(system, "Version").and_then(leaf_text);
        if !(version == Some("0") || (matches!(event_id, 1102 | 4719) && version == Some("1"))) {
            return Err(ParseError::InvalidSource);
        }
    }
    let record_id = child(system, "EventRecordID")
        .and_then(leaf_text)
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|id| *id != 0)
        .ok_or(ParseError::MissingField)?;
    let activity = match event_id {
        4624 | 4625 => {
            let data = child(root, "EventData").ok_or(ParseError::MissingField)?;
            let mut types = data.children().filter(|n| {
                n.has_tag_name((NS, "Data")) && n.attribute("Name") == Some("LogonType")
            });
            let kind = types
                .next()
                .and_then(leaf_text)
                .ok_or(ParseError::MissingField)?;
            if types.next().is_some() {
                return Err(ParseError::InvalidXml);
            }
            match (event_id, kind) {
                (4624, "3") => Activity::NetworkLogonSucceeded,
                (4625, "3") => Activity::NetworkLogonFailed,
                (4624, "10") => Activity::RemoteInteractiveLogonSucceeded,
                (4625, "10") => Activity::RemoteInteractiveLogonFailed,
                (_, value) if value.parse::<u32>().is_ok() => return Ok(None),
                _ => return Err(ParseError::MissingField),
            }
        }
        4778 => Activity::SessionReconnected,
        4779 => Activity::SessionDisconnected,
        5140 => Activity::ShareAuditEvent,
        5145 => Activity::ShareAccessCheck,
        4719 => Activity::AuditPolicyChanged,
        1100 => Activity::EventLogShutdown,
        1101 => Activity::AuditEventsDropped,
        1102 => Activity::AuditLogCleared,
        _ => return Ok(None),
    };
    Ok(Some(Observation {
        record_id,
        event_id,
        logged_utc: child(system, "TimeCreated")
            .filter(|node| node.children().next().is_none())
            .and_then(|node| node.attribute("SystemTime"))
            .and_then(LoggedUtc::parse),
        activity,
        audit_outcome: audit_outcome(system),
        endpoint_hint: endpoint_hint(root, event_id),
        source_hint: if health || session_lifecycle {
            SourceHint::Unknown
        } else {
            source_hint(root)
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(id: u32, kind: &str) -> String {
        format!(
            r#"<Event xmlns="{NS}"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>{id}</EventID><EventRecordID>42</EventRecordID><Channel>Security</Channel></System><EventData><Data Name="LogonType">{kind}</Data></EventData></Event>"#
        )
    }

    #[test]
    fn rejection_metadata_is_bounded_and_not_acceptance() {
        let xml =
            fixture(4624, "").replace("<EventRecordID>", "<Version>2</Version><EventRecordID>");
        assert_eq!(rejection_metadata(&xml), (0, 2));
        assert_eq!(parse_event(&xml), Err(ParseError::MissingField));
        assert_eq!(rejection_metadata(&xml.replace("4624", "99999")), (10, 4));
        assert_eq!(
            rejection_metadata(&xml.replace("Security</Channel>", "Other</Channel>")),
            (10, 4)
        );
        assert_eq!(rejection_metadata("<broken"), (10, 4));
        assert_eq!(
            rejection_metadata(&xml.replace("<Version>2", "<Version>99")),
            (0, 3)
        );
        assert_eq!(
            rejection_metadata(&xml.replace("<Version>2", "<Version>private")),
            (0, 4)
        );
    }

    #[test]
    fn logged_time_is_optional_validated_and_not_attribution() {
        let xml = fixture(4624, "3");
        assert!(parse_event(&xml).unwrap().unwrap().logged_utc.is_none());
        for stamp in ["2024-02-29T23:59:59Z", "2024-02-29T23:59:59.1234567Z"] {
            let dated = xml.replace(
                "</System>",
                &format!(r#"<TimeCreated SystemTime="{stamp}"/></System>"#),
            );
            let result = parse_event(&dated).unwrap().unwrap();
            assert_eq!(result.logged_utc.unwrap().as_str(), "2024-02-29T23:59:59Z");
            assert_eq!(result.activity, Activity::NetworkLogonSucceeded);
            assert_eq!(result.source_hint, SourceHint::Unknown);
            let duplicate = dated.replace(
                "</System>",
                r#"<TimeCreated SystemTime="2024-01-01T00:00:00Z"/></System>"#,
            );
            assert!(
                parse_event(&duplicate)
                    .unwrap()
                    .unwrap()
                    .logged_utc
                    .is_none()
            );
        }
        for invalid in [
            "2023-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2024-04-31T00:00:00Z",
            "0000-01-01T00:00:00Z",
            "2024-01-00T00:00:00Z",
            "2024-13-01T00:00:00Z",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:60:00Z",
            "2024-01-01T00:00:60Z",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:00.1234567890Z",
            "2024-01-01T00:00:00+01:00",
            "2024-01-01T00:00:00",
            "2024-01-01T00:00:00.privateZ",
            "2024-01-01T00:00:00.éZ",
        ] {
            assert_eq!(LoggedUtc::parse(invalid), None);
            let dated = xml.replace(
                "</System>",
                &format!(r#"<TimeCreated SystemTime="{invalid}"/></System>"#),
            );
            assert!(parse_event(&dated).unwrap().unwrap().logged_utc.is_none());
        }
        assert!(LoggedUtc::parse("2000-02-29T00:00:00Z").is_some());
    }

    #[test]
    fn supported_logons() {
        for (id, kind, expected) in [
            (4624, "3", Activity::NetworkLogonSucceeded),
            (4625, "3", Activity::NetworkLogonFailed),
            (4624, "10", Activity::RemoteInteractiveLogonSucceeded),
            (4625, "10", Activity::RemoteInteractiveLogonFailed),
        ] {
            assert_eq!(
                parse_event(&fixture(id, kind)).unwrap().unwrap().activity,
                expected
            );
        }
    }

    #[test]
    fn local_logon_ignored() {
        assert_eq!(parse_event(&fixture(4624, "2")), Ok(None));
    }

    #[test]
    fn share_check_is_not_copy() {
        assert_eq!(
            parse_event(&fixture(5145, "")).unwrap().unwrap().activity,
            Activity::ShareAccessCheck
        );
    }

    #[test]
    fn share_event_outcome_not_inferred() {
        assert_eq!(
            parse_event(&fixture(5140, "")).unwrap().unwrap().activity,
            Activity::ShareAuditEvent
        );
    }

    #[test]
    fn invalid_source_and_missing_data_rejected() {
        assert_eq!(
            parse_event(&fixture(4624, "3").replace("Security</Channel>", "System</Channel>")),
            Err(ParseError::InvalidSource)
        );
        assert_eq!(
            parse_event(&fixture(4624, "")),
            Err(ParseError::MissingField)
        );
        assert_eq!(parse_event("<broken"), Err(ParseError::InvalidXml));
        assert_eq!(
            parse_event(&"x".repeat(MAX_XML_BYTES + 1)),
            Err(ParseError::Oversize)
        );
    }

    #[test]
    fn excessive_nodes_and_dtd_are_rejected() {
        let xml = format!("<x>{}</x>", "<n/>".repeat(MAX_XML_NODES as usize));
        assert!(xml.len() < MAX_XML_BYTES);
        assert_eq!(parse_event(&xml), Err(ParseError::InvalidXml));
        let xml = r#"<!DOCTYPE x [<!ENTITY e "test">]><x>&e;</x>"#;
        assert_eq!(parse_event(xml), Err(ParseError::InvalidXml));
    }

    #[test]
    fn duplicate_type_rejected() {
        let xml = fixture(4624, "3").replace(
            "</EventData>",
            "<Data Name=\"LogonType\">10</Data></EventData>",
        );
        assert_eq!(parse_event(&xml), Err(ParseError::InvalidXml));
    }

    #[test]
    fn duplicate_event_identity_rejected() {
        let xml = fixture(4624, "3").replace("</EventID>", "</EventID><EventID>4625</EventID>");
        assert_eq!(parse_event(&xml), Err(ParseError::MissingField));
    }

    fn share_fixture(share: &str, target: &str, keywords: &str, ip: &str) -> String {
        fixture(5145, "")
            .replace(
                "</System>",
                &format!("<Keywords>{keywords}</Keywords></System>"),
            )
            .replace(
                "</EventData>",
                &format!(
                    r#"<Data Name="ShareName">{share}</Data><Data Name="RelativeTargetName">{target}</Data><Data Name="IpAddress">{ip}</Data></EventData>"#
                ),
            )
    }

    #[test]
    fn exact_ipc_endpoint_and_audit_outcome_are_independent() {
        let xml = share_fixture(
            r"\\*\IPC$",
            "WINREG",
            "0x8020000000000000",
            "::ffff:127.0.0.1",
        );
        let result = parse_event(&xml).unwrap().unwrap();
        assert_eq!(result.activity, Activity::ShareAccessCheck);
        assert_eq!(result.endpoint_hint, EndpointHint::RemoteRegistryPipe);
        assert_eq!(result.audit_outcome, AuditOutcome::Success);
        assert_eq!(result.source_hint, SourceHint::Loopback);
        let xml = share_fixture(r"\\*\IPC$", "eventlog", "0x8010000000000000", "192.0.2.1");
        let result = parse_event(&xml).unwrap().unwrap();
        assert_eq!(result.endpoint_hint, EndpointHint::LegacyEventLogPipe);
        assert_eq!(result.audit_outcome, AuditOutcome::Failure);
        assert_eq!(result.source_hint, SourceHint::NonLoopbackAddress);
    }

    #[test]
    fn unrelated_paths_are_not_rpc_hints() {
        for (share, target) in [
            (r"\\*\C$", "winreg"),
            (r"\\*\IPC$", "winreg-extra"),
            (r"\\*\IPC$", r"folder\eventlog"),
            (r"\\*\IPC$", "eventlog "),
        ] {
            let xml = share_fixture(share, target, "0x0", "-");
            let result = parse_event(&xml).unwrap().unwrap();
            assert_eq!(result.endpoint_hint, EndpointHint::None);
            assert_eq!(result.audit_outcome, AuditOutcome::Unknown);
            assert_eq!(result.source_hint, SourceHint::Unknown);
        }
    }

    #[test]
    fn ambiguous_metadata_does_not_promote_evidence() {
        let xml = share_fixture(r"\\*\IPC$", "winreg", "0x8030000000000000", "::").replace(
            "</EventData>",
            "<Data Name=\"RelativeTargetName\">eventlog</Data></EventData>",
        );
        let result = parse_event(&xml).unwrap().unwrap();
        assert_eq!(result.endpoint_hint, EndpointHint::None);
        assert_eq!(result.audit_outcome, AuditOutcome::Unknown);
        assert_eq!(result.source_hint, SourceHint::Unknown);
    }

    fn health_fixture(id: u32) -> String {
        let (provider, guid) = if id == 4719 {
            (
                "Microsoft-Windows-Security-Auditing",
                "{54849625-5478-4994-A5BA-3E3B0328C30D}",
            )
        } else {
            (
                "Microsoft-Windows-Eventlog",
                "{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}",
            )
        };
        format!(
            r#"<Event xmlns="{NS}"><System><Provider Name="{provider}" Guid="{guid}"/><EventID>{id}</EventID><Version>0</Version><EventRecordID>42</EventRecordID><Channel>Security</Channel></System><EventData><Data Name="IpAddress">192.0.2.1</Data></EventData></Event>"#
        )
    }

    #[test]
    fn health_observations_do_not_attribute_origin() {
        for (id, activity) in [
            (1100, Activity::EventLogShutdown),
            (1101, Activity::AuditEventsDropped),
            (1102, Activity::AuditLogCleared),
            (4719, Activity::AuditPolicyChanged),
        ] {
            let item = parse_event(&health_fixture(id)).unwrap().unwrap();
            assert_eq!(item.activity, activity);
            assert_eq!(item.source_hint, SourceHint::Unknown);
            assert_eq!(item.endpoint_hint, EndpointHint::None);
            assert_eq!(item.audit_outcome, AuditOutcome::Unknown);
        }
    }

    #[test]
    fn log_clear_v1_keeps_payload_and_origin_out_of_observation() {
        let v0 = health_fixture(1102);
        let v1 = v0.replace("<Version>0", "<Version>1").replace(
            "</Event>",
            r#"<UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog"><ClientProcessId>1234</ClientProcessId><ClientProcessStartKey>5678</ClientProcessStartKey></LogFileCleared></UserData></Event>"#,
        );
        assert_eq!(parse_event(&v1), parse_event(&v0));
        let item = parse_event(&v1).unwrap().unwrap();
        assert_eq!(item.activity, Activity::AuditLogCleared);
        assert_eq!(item.source_hint, SourceHint::Unknown);
        assert_eq!(item.endpoint_hint, EndpointHint::None);
        for rejected in [
            v1.replace("Guid=\"", "Other=\""),
            v1.replace(
                "<Version>1</Version>",
                "<Version>1</Version><Version>0</Version>",
            ),
            v1.replace("<Version>1</Version>", ""),
            v1.replace("Security</Channel>", "System</Channel>"),
        ] {
            assert_eq!(parse_event(&rejected), Err(ParseError::InvalidSource));
        }
    }

    #[test]
    fn audit_policy_v1_keeps_payload_and_origin_out_of_observation() {
        let v0 = health_fixture(4719);
        let v1 = v0.replace("<Version>0", "<Version>1").replace(
            "</EventData>",
            r#"<Data Name="ClientProcessId">1234</Data><Data Name="ClientProcessStartKey">5678</Data></EventData>"#,
        );
        assert_eq!(parse_event(&v1), parse_event(&v0));
        let item = parse_event(&v1).unwrap().unwrap();
        assert_eq!(item.activity, Activity::AuditPolicyChanged);
        assert_eq!(item.source_hint, SourceHint::Unknown);
        assert_eq!(item.endpoint_hint, EndpointHint::None);
        for rejected in [
            v1.replace("Guid=\"", "Other=\""),
            v1.replace("54849625", "54849626"),
            v1.replace(
                "Microsoft-Windows-Security-Auditing",
                "Microsoft-Windows-Eventlog",
            ),
            v1.replace(
                "<Version>1</Version>",
                "<Version>1</Version><Version>0</Version>",
            ),
            v1.replace("<Version>1</Version>", ""),
            v1.replace("<Version>1</Version>", "<Version>2</Version>"),
            v1.replace("Security</Channel>", "System</Channel>"),
        ] {
            assert_eq!(parse_event(&rejected), Err(ParseError::InvalidSource));
        }
    }

    #[test]
    fn session_lifecycle_is_metadata_only_not_remote_origin() {
        for (id, activity) in [
            (4778, Activity::SessionReconnected),
            (4779, Activity::SessionDisconnected),
        ] {
            let xml = health_fixture(4719)
                .replace("<EventID>4719", &format!("<EventID>{id}"))
                .replace(
                    "</System>",
                    "<Keywords>0x8020000000000000</Keywords></System>",
                );
            let base = parse_event(&xml).unwrap().unwrap();
            assert_eq!(base.activity, activity);
            assert_eq!(base.audit_outcome, AuditOutcome::Success);
            assert_eq!(base.source_hint, SourceHint::Unknown);
            assert_eq!(base.endpoint_hint, EndpointHint::None);
            for session in ["Console", "RDP-Tcp#6", "31C5CE94259D4006A9E4#3"] {
                let payload = xml.replace(
                    "</EventData>",
                    &format!(r#"<Data Name="SessionName">{session}</Data><Data Name="ClientAddress">192.0.2.1</Data><Data Name="AccountName">synthetic</Data></EventData>"#),
                );
                assert_eq!(parse_event(&payload).unwrap().unwrap(), base);
            }
            for bad in [
                xml.replace("<Version>0", "<Version>1"),
                xml.replace("<Version>0</Version>", ""),
                xml.replace("Guid=\"", "Other=\""),
                xml.replace("Security</Channel>", "System</Channel>"),
                xml.replace(
                    "Microsoft-Windows-Security-Auditing",
                    "Microsoft-Windows-Eventlog",
                ),
                xml.replace(
                    "<Version>0</Version>",
                    "<Version>0</Version><Version>0</Version>",
                ),
            ] {
                assert_eq!(parse_event(&bad), Err(ParseError::InvalidSource));
            }
        }
    }

    #[test]
    fn health_schema_mismatch_is_rejected() {
        for id in [1100, 1101, 1102, 4719] {
            let xml = health_fixture(id);
            for changed in [
                xml.replace("<Version>0", "<Version>2"),
                xml.replace("<Version>0</Version>", ""),
                xml.replace("Guid=\"", "Other=\""),
                xml.replace("Microsoft-Windows-", "Unexpected-"),
                xml.replace("Security</Channel>", "System</Channel>"),
                xml.replace(
                    "<Version>0</Version>",
                    "<Version>0</Version><Version>0</Version>",
                ),
            ] {
                assert_eq!(parse_event(&changed), Err(ParseError::InvalidSource));
            }
        }
        for id in [1100, 1101] {
            let xml = health_fixture(id).replace("<Version>0", "<Version>1");
            assert_eq!(parse_event(&xml), Err(ParseError::InvalidSource));
        }
        let wrong_provider = health_fixture(1102).replace(
            "Microsoft-Windows-Eventlog",
            "Microsoft-Windows-Security-Auditing",
        );
        assert_eq!(parse_event(&wrong_provider), Err(ParseError::InvalidSource));
    }
}
