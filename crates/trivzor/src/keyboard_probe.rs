//! Hosted-only foreground registration metadata experiment; never reads any input.
use crate::snapshot::wide;
use std::mem::size_of;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use std::{io, ptr, thread};
use windows_sys::Win32::System::Diagnostics::Etw::{
    EVENT_RECORD, PROPERTY_DATA_DESCRIPTOR, TdhGetProperty, TdhGetPropertySize,
};
use windows_sys::Win32::UI::Input::{
    GetRegisteredRawInputDevices, RAWINPUTDEVICE, RIDEV_REMOVE, RegisterRawInputDevices,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};
use windows_sys::core::GUID;

const WIN32K: GUID = GUID::from_u128(0x8c416c79_d49b_4f01_a467_e56d3aa8234c);
static REGISTRATION: AtomicU32 = AtomicU32::new(0);
static CONTROL: AtomicU32 = AtomicU32::new(0);
static REJECTED: AtomicU32 = AtomicU32::new(0);
static CLASSES: [AtomicU32; 4] = [const { AtomicU32::new(0) }; 4];

#[derive(Debug, PartialEq, Eq)]
enum RegistrationClass {
    ForegroundMouse = 0,
    ForegroundKeyboard = 1,
    Other = 2,
    Failed = 3,
}

fn registration_class(result: u32, page: u16, usage: u16, flags: u32) -> RegistrationClass {
    if result == 0 {
        return RegistrationClass::Failed;
    }
    match (page, usage, flags) {
        (1, 2, 0) => RegistrationClass::ForegroundMouse,
        (1, 6, 0) => RegistrationClass::ForegroundKeyboard,
        _ => RegistrationClass::Other,
    }
}

// SAFETY: event is a live borrowed record in its callback, with the exact
// own-process descriptor and preflighted fixed-size schema. The only callers
// request four numeric registration metadata fields; never input or pointers.
unsafe fn fixed_property<const N: usize>(event: *mut EVENT_RECORD, name: &str) -> Option<[u8; N]> {
    let name = wide(name);
    let property = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: name.as_ptr() as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    let expected = u32::try_from(N).ok()?;
    let mut length = 0u32;
    // SAFETY: borrowed live event, exact named descriptor and writable size.
    let status = unsafe { TdhGetPropertySize(event, 0, ptr::null(), 1, &property, &mut length) };
    if status != 0 || length != expected {
        return None;
    }
    let mut value = [0u8; N];
    // SAFETY: exact checked length, bounded stack output and live record.
    let status = unsafe {
        TdhGetProperty(
            event,
            0,
            ptr::null(),
            1,
            &property,
            length,
            value.as_mut_ptr(),
        )
    };
    (status == 0).then_some(value)
}

fn increment(counter: &AtomicU32) {
    if counter
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            value.checked_add(1)
        })
        .is_err()
    {
        REJECTED.store(u32::MAX, Ordering::Relaxed);
    }
}

unsafe extern "system" fn record(event: *mut EVENT_RECORD) {
    if event.is_null() {
        increment(&REJECTED);
        return;
    }
    // SAFETY: callback-borrowed header; no direct UserData access, extended
    // data, keyboard state, input messages, or pointer fields.
    let header = unsafe { &(*event).EventHeader };
    if !crate::dxgi_manifest::same_guid(&header.ProviderId, &WIN32K)
        || header.ProcessId != std::process::id()
    {
        return;
    }
    let item = &header.EventDescriptor;
    let counter = match item.Id {
        1000 => &CONTROL,
        1001 => &REGISTRATION,
        _ => return,
    };
    if item.Version != 0
        || item.Opcode != 0
        || item.Level != 4
        || item.Keyword & 0x0000_ffff_ffff_ffff != 0x400
    {
        increment(&REJECTED);
        return;
    }
    increment(counter);
    if item.Id != 1001 {
        return;
    }
    // SAFETY: exact own-process descriptor; the hosted workflow preflights
    // the complete v0 schema fingerprint. Read only these four scalars via TDH.
    let (Some(result), Some(page), Some(usage), Some(flags)) = (unsafe {
        (
            fixed_property::<4>(event, "ReturnValue"),
            fixed_property::<2>(event, "UsagePage"),
            fixed_property::<2>(event, "Usage"),
            fixed_property::<4>(event, "Flags"),
        )
    }) else {
        increment(&REJECTED);
        return;
    };
    let class = registration_class(
        u32::from_le_bytes(result),
        u16::from_le_bytes(page),
        u16::from_le_bytes(usage),
        u32::from_le_bytes(flags),
    );
    increment(&CLASSES[class as usize]);
}

#[test]
fn registration_metadata_does_not_promote_other_or_failed_calls() {
    use RegistrationClass::*;
    assert_eq!(registration_class(1, 1, 2, 0), ForegroundMouse);
    assert_eq!(registration_class(1, 1, 6, 0), ForegroundKeyboard);
    assert_eq!(registration_class(0, 1, 6, 0), Failed);
    assert_eq!(registration_class(0, 1, 2, 0), Failed);
    assert_eq!(registration_class(1, 2, 6, 0), Other);
    assert_eq!(registration_class(1, 1, 7, 0), Other);
    assert_eq!(registration_class(1, 1, 6, u32::MAX), Other);
}

fn no_foreground() -> io::Result<()> {
    // SAFETY: read-only foreground ownership check. No title or input read.
    let window = unsafe { GetForegroundWindow() };
    if !window.is_null() {
        let mut pid = 0;
        if unsafe { GetWindowThreadProcessId(window, &mut pid) } == 0 || pid == std::process::id() {
            return Err(io::Error::other(
                "fixture foreground state unsafe or unknown",
            ));
        }
    }
    Ok(())
}

fn report_error(stage: &str, error: &io::Error) {
    println!(
        "Win32k fixture stage {stage}: failed; Win32={:?}",
        error.raw_os_error()
    );
}

fn registrations() -> io::Result<Vec<RAWINPUTDEVICE>> {
    let mut devices = vec![RAWINPUTDEVICE::default(); 4];
    let mut count = devices.len() as u32;
    let size = size_of::<RAWINPUTDEVICE>() as u32;
    // SAFETY: bounded initialized buffer for current-process registration
    // metadata only. A null sizing query can return insufficient buffer
    // even for an empty registration set. Never read device input.
    let result = unsafe { GetRegisteredRawInputDevices(devices.as_mut_ptr(), &mut count, size) };
    if result == u32::MAX {
        let error = io::Error::last_os_error();
        report_error("GetRegisteredRawInputDevices", &error);
        return Err(error);
    }
    if result as usize > devices.len() || count as usize > devices.len() {
        return Err(io::Error::other(
            "fixture registration metadata outside bounds",
        ));
    }
    devices.truncate(result as usize);
    Ok(devices)
}

struct Registration {
    usage: u16,
    active: bool,
}

impl Registration {
    fn open(usage: u16) -> io::Result<Self> {
        no_foreground()?;
        if !matches!(usage, 2 | 6) || !registrations()?.is_empty() {
            return Err(io::Error::other("unexpected existing fixture registration"));
        }
        let device = RAWINPUTDEVICE {
            usUsagePage: 1,
            usUsage: usage,
            dwFlags: 0,
            hwndTarget: ptr::null_mut(),
        };
        // SAFETY: dedicated test process only; foreground-only, no target
        // window, no background sink, no input message pump or data read.
        if unsafe { RegisterRawInputDevices(&device, 1, size_of::<RAWINPUTDEVICE>() as u32) } == 0 {
            let error = io::Error::last_os_error();
            report_error("RegisterRawInputDevices foreground", &error);
            return Err(error);
        }
        println!("Win32k fixture stage foreground registration API: succeeded.");
        let owned = Self {
            usage,
            active: true,
        };
        let devices = registrations()?;
        if devices.len() != 1
            || devices[0].usUsagePage != 1
            || devices[0].usUsage != usage
            || devices[0].dwFlags != 0
            || !devices[0].hwndTarget.is_null()
        {
            return Err(io::Error::other(
                "registration metadata differs from fixture",
            ));
        }
        no_foreground()?;
        Ok(owned)
    }

    fn remove(&mut self) -> io::Result<()> {
        if self.active {
            let device = RAWINPUTDEVICE {
                usUsagePage: 1,
                usUsage: self.usage,
                dwFlags: RIDEV_REMOVE,
                hwndTarget: ptr::null_mut(),
            };
            // SAFETY: remove only the exact registration this fixture owns.
            if unsafe { RegisterRawInputDevices(&device, 1, size_of::<RAWINPUTDEVICE>() as u32) }
                == 0
            {
                let error = io::Error::last_os_error();
                report_error("RegisterRawInputDevices removal", &error);
                return Err(error);
            }
            self.active = false;
        }
        Ok(())
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

fn sample(action: impl FnOnce() -> io::Result<()>) -> io::Result<[u32; 6]> {
    REGISTRATION.store(0, Ordering::Relaxed);
    CONTROL.store(0, Ordering::Relaxed);
    REJECTED.store(0, Ordering::Relaxed);
    for counter in &CLASSES {
        counter.store(0, Ordering::Relaxed);
    }
    let pids = [std::process::id()];
    let (loss, outcome) = crate::etw_probe::interval(
        &WIN32K,
        [1000, 1001],
        Some(&pids),
        0x400,
        Some(record),
        action,
    )
    .inspect_err(|error| report_error("ETW session/consumer", error))?;
    outcome.inspect_err(|error| report_error("ETW enable or action", error))?;
    let counts = [
        CONTROL.load(Ordering::Relaxed),
        REGISTRATION.load(Ordering::Relaxed),
        CLASSES[0].load(Ordering::Relaxed),
        CLASSES[1].load(Ordering::Relaxed),
        CLASSES[2].load(Ordering::Relaxed),
        CLASSES[3].load(Ordering::Relaxed),
    ];
    let classified = counts[2..]
        .iter()
        .try_fold(0u32, |sum, count| sum.checked_add(*count));
    if loss != (0, 0, 0)
        || REJECTED.load(Ordering::Relaxed) != 0
        || classified != Some(counts[1])
    {
        return Err(io::Error::other(
            "registration metadata interval incomplete",
        ));
    }
    Ok(counts)
}

#[test]
#[ignore = "disposable hosted foreground registration metadata fixture only"]
fn controlled_foreground_registration() {
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    assert_eq!(
        std::env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted")
    );
    assert_eq!(
        std::env::var("TRIVZOR_CI_KEYBOARD_REGISTRATION").as_deref(),
        Ok("1")
    );
    no_foreground().expect("fixture has no foreground window");
    assert!(
        registrations()
            .expect("initial registration metadata")
            .is_empty()
    );
    let idle = sample(|| {
        thread::sleep(Duration::from_millis(100));
        Ok(())
    })
    .expect("idle registration metadata interval");
    assert_eq!(idle, [0; 6], "unexpected idle registration metadata");
    for (usage, label) in [(2, "mouse"), (6, "keyboard")] {
        // Hold the owned registration through the stop/flush boundary,
        // then remove it outside the observed interval.
        println!("Win32k fixture scenario: foreground {label} registration.");
        let mut owned = None;
        let result = sample(|| {
            println!("Win32k fixture stage ETW enabled: action entered.");
            owned = Some(Registration::open(usage)?);
            println!("Win32k fixture stage registration metadata: verified.");
            // Match the idle control's finite dwell. Do not read or generate input.
            // Avoid stopping immediately after the consumer thread is spawned.
            thread::sleep(Duration::from_millis(100));
            Ok(())
        });
        if let Some(mut registration) = owned {
            registration
                .remove()
                .expect("remove exact fixture registration");
        }
        assert!(
            registrations()
                .expect("postflight registration metadata")
                .is_empty()
        );
        no_foreground().expect("fixture remains outside foreground");
        let counts = result.expect("controlled foreground registration interval");
        println!(
            "Win32k own-process {label} foreground registration: control={}, registration={}",
            counts[0], counts[1]
        );
        assert_eq!(counts[0], 0, "unexpected WinEvent control header");
        if counts[1] == 0 {
            println!(
                "INCONCLUSIVE: successful foreground {label} registration, no matching header."
            );
            continue;
        }
        let expected = if usage == 2 {
            [counts[1], 0, 0, 0]
        } else {
            [0, counts[1], 0, 0]
        };
        assert_eq!(
            counts[2..],
            expected,
            "event registration metadata differs from independent own API action"
        );
        println!(
            "Win32k own-process registration classes: mouse={}, keyboard={}, other={}, failed={}; not input delivery or interception.",
            counts[2], counts[3], counts[4], counts[5]
        );
    }
}
