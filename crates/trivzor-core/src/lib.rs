#![forbid(unsafe_code)]

const NS: &str = "http://schemas.microsoft.com/win/2004/08/events/event";
pub const MAX_XML_BYTES: usize = 256 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Activity {
    NetworkLogonSucceeded,
    NetworkLogonFailed,
    RemoteInteractiveLogonSucceeded,
    RemoteInteractiveLogonFailed,
    ShareAuditEvent,
    ShareAccessCheck,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Observation {
    pub record_id: u64,
    pub event_id: u32,
    pub activity: Activity,
}

#[derive(Debug, PartialEq, Eq)]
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

pub fn parse_event(xml: &str) -> Result<Option<Observation>, ParseError> {
    if xml.len() > MAX_XML_BYTES {
        return Err(ParseError::Oversize);
    }
    let doc = roxmltree::Document::parse(xml).map_err(|_| ParseError::InvalidXml)?;
    let root = doc.root_element();
    if !root.has_tag_name((NS, "Event")) {
        return Err(ParseError::InvalidSource);
    }
    let system = child(root, "System").ok_or(ParseError::MissingField)?;
    let provider = child(system, "Provider").ok_or(ParseError::MissingField)?;
    if provider.attribute("Name") != Some("Microsoft-Windows-Security-Auditing")
        || child(system, "Channel").and_then(|n| n.text()) != Some("Security")
    {
        return Err(ParseError::InvalidSource);
    }
    let event_id = child(system, "EventID")
        .and_then(|n| n.text())
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or(ParseError::MissingField)?;
    let record_id = child(system, "EventRecordID")
        .and_then(|n| n.text())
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
                .and_then(|n| n.text())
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
        5140 => Activity::ShareAuditEvent,
        5145 => Activity::ShareAccessCheck,
        _ => return Ok(None),
    };
    Ok(Some(Observation {
        record_id,
        event_id,
        activity,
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
}
