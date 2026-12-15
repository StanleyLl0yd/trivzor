//! Hosted-only foreground registration experiment; never reads any input.
use std::mem::size_of;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use std::{io, ptr, thread};
use windows_sys::Win32::System::Diagnostics::Etw::EVENT_RECORD;
use windows_sys::Win32::UI::Input::{
    GetRegisteredRawInputDevices, RAWINPUTDEVICE, RIDEV_REMOVE, RegisterRawInputDevices,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};
use windows_sys::core::GUID;

const WIN32K: GUID = GUID::from_u128(0x8c416c79_d49b_4f01_a467_e56d3aa8234c);
static REGISTRATION: AtomicU32 = AtomicU32::new(0);
static CONTROL: AtomicU32 = AtomicU32::new(0);
static REJECTED: AtomicU32 = AtomicU32::new(0);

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
    // SAFETY: callback-borrowed header only; never inspect UserData,
    // extended data, keyboard state, input messages, or pointer fields.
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

fn sample(action: impl FnOnce() -> io::Result<()>) -> io::Result<[u32; 2]> {
    REGISTRATION.store(0, Ordering::Relaxed);
    CONTROL.store(0, Ordering::Relaxed);
    REJECTED.store(0, Ordering::Relaxed);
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
    ];
    if loss != (0, 0, 0) || REJECTED.load(Ordering::Relaxed) != 0 {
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
    assert_eq!(idle, [0, 0], "unexpected idle registration header");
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
        println!(
            "Observed registration header for owned {label} API action; not input delivery or keyboard interception."
        );
    }
}
