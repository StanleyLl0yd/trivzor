use std::{io, ptr};
use trivzor_core::{MAX_XML_BYTES, parse_event};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS};
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
    EvtRender, EvtRenderEventXml,
};

struct Handle(EVT_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns one valid, nonzero Event Log handle.
        unsafe { EvtClose(self.0) };
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn render(event: &Handle) -> io::Result<String> {
    let (mut bytes, mut count) = (0, 0);
    // SAFETY: live event handle, valid writable counters; null zero-sized output buffer.
    let first = unsafe {
        EvtRender(
            0,
            event.0,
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
            event.0,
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
    let filter = wide("*[System[(EventID=4624 or EventID=4625 or EventID=5140 or EventID=5145)]]");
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
