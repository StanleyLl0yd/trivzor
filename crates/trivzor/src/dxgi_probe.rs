//! Test-only DXGI object lifecycle, without any frame acquisition or pixel access.
use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::sync::atomic::{AtomicU32, Ordering};
use std::{io, ptr};
use windows_sys::Win32::System::Diagnostics::Etw::EVENT_RECORD;
use windows_sys::core::GUID;

const DXGKRNL: GUID = GUID::from_u128(0x802ec45a_1e99_4b83_9920_87c98277ba9d);
const DXGI_DEVICE: GUID = GUID::from_u128(0x54ec77fa_1377_44e6_8c32_88fd5f44c84c);
const DXGI_OUTPUT1: GUID = GUID::from_u128(0x00cddea8_939b_4b83_a340_a685226666cc);

#[link(name = "d3d11")]
unsafe extern "system" {
    #[link_name = "D3D11CreateDevice"]
    fn create_device(
        adapter: *mut c_void,
        driver_type: i32,
        software: *mut c_void,
        flags: u32,
        feature_levels: *const i32,
        count: u32,
        sdk_version: u32,
        device: *mut *mut c_void,
        feature_level: *mut i32,
        context: *mut *mut c_void,
    ) -> i32;
}

// Narrow, test-only SDK ABI. Only declared methods are invoked; unused slots
// preserve the inherited COM layout, never expose a callable generic dispatch.
// IUnknown -> IDXGIObject -> IDXGIDevice / IDXGIAdapter / IDXGIOutput1.
#[repr(C)]
struct Unknown {
    query: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32,
    add_ref: usize,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct Object {
    unknown: Unknown,
    private_data_and_parent: [usize; 4],
}

#[repr(C)]
struct Device {
    object: Object,
    get_adapter: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
}

#[repr(C)]
struct Adapter {
    object: Object,
    enum_outputs: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32,
}

#[repr(C)]
struct Output1 {
    object: Object,
    output_and_output1_methods: [usize; 15],
    duplicate_output: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32,
}

const _: () = {
    assert!(offset_of!(Unknown, release) == 2 * size_of::<usize>());
    assert!(offset_of!(Device, get_adapter) == 7 * size_of::<usize>());
    assert!(offset_of!(Adapter, enum_outputs) == 7 * size_of::<usize>());
    assert!(offset_of!(Output1, duplicate_output) == 22 * size_of::<usize>());
};

struct Com(*mut c_void);

impl Com {
    fn from_result(status: i32, raw: *mut c_void) -> io::Result<Self> {
        if status < 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        if raw.is_null() {
            return Err(io::Error::other("missing COM interface"));
        }
        Ok(Self(raw))
    }

    /// # Safety
    /// T must describe the leading slots of the exact owned interface.
    unsafe fn table<T>(&self) -> &T {
        // SAFETY: successful COM acquisition guarantees the interface vtable;
        // the caller selects the matching layout, valid for this ownership.
        unsafe { &**self.0.cast::<*const T>() }
    }

    fn query(&self, guid: &GUID) -> io::Result<Self> {
        let mut raw = ptr::null_mut();
        // SAFETY: every COM interface begins with IUnknown; valid GUID/output.
        let status = unsafe { (self.table::<Unknown>().query)(self.0, guid, &mut raw) };
        Self::from_result(status, raw)
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        // SAFETY: owns one reference to a COM interface with IUnknown prefix.
        unsafe { (self.table::<Unknown>().release)(self.0) };
    }
}

fn open_output() -> io::Result<(Com, Com)> {
    let mut raw = ptr::null_mut();
    // SAFETY: documented default hardware adapter, default feature levels,
    // D3D11_SDK_VERSION=7, only an owned device output requested.
    let status = unsafe {
        create_device(
            ptr::null_mut(),
            1,
            ptr::null_mut(),
            0,
            ptr::null(),
            0,
            7,
            &mut raw,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    let device = Com::from_result(status, raw)?;
    let dxgi = device.query(&DXGI_DEVICE)?;
    let mut raw = ptr::null_mut();
    // SAFETY: QI above obtained IDXGIDevice, get_adapter is its first method.
    let status = unsafe { (dxgi.table::<Device>().get_adapter)(dxgi.0, &mut raw) };
    let adapter = Com::from_result(status, raw)?;
    let mut raw = ptr::null_mut();
    // SAFETY: GetAdapter returned IDXGIAdapter; only first output, no contents.
    let status = unsafe { (adapter.table::<Adapter>().enum_outputs)(adapter.0, 0, &mut raw) };
    let output = Com::from_result(status, raw)?.query(&DXGI_OUTPUT1)?;
    Ok((device, output))
}

fn create_and_release() -> io::Result<()> {
    let (device, output) = open_output()?;
    let mut raw = ptr::null_mut();
    // SAFETY: live IDXGIOutput1 and device on its adapter. Only create/release
    // the duplication interface. No AcquireNextFrame, Map or pixel access.
    let status =
        unsafe { (output.table::<Output1>().duplicate_output)(output.0, device.0, &mut raw) };
    drop(Com::from_result(status, raw)?);
    Ok(())
}

fn unavailable(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error().map(|value| value as u32),
        Some(0x887a0002 | 0x887a0004 | 0x887a0022 | 0x887a0026 | 0x887a0028 | 0x80070005)
    )
}

// Event ID x emitter class: fixture / System / other. Never retain identifiers
// or inspect UserData. Single callback thread, saturating count.
static COUNTS: [AtomicU32; 6] = [const { AtomicU32::new(0) }; 6];
static REJECTED: AtomicU32 = AtomicU32::new(0);

fn increment(value: &AtomicU32) {
    value.store(
        value.load(Ordering::Relaxed).saturating_add(1),
        Ordering::Relaxed,
    );
}

unsafe extern "system" fn record(event: *mut EVENT_RECORD) {
    if event.is_null() {
        increment(&REJECTED);
        return;
    }
    // SAFETY: ETW lends this header only for the callback.
    let header = unsafe { &(*event).EventHeader };
    let provider = &header.ProviderId;
    if provider.data1 != DXGKRNL.data1
        || provider.data2 != DXGKRNL.data2
        || provider.data3 != DXGKRNL.data3
        || provider.data4 != DXGKRNL.data4
    {
        return;
    }
    let base = match header.EventDescriptor.Id {
        1073 => 0,
        1078 => 3,
        _ => return,
    };
    if header.EventDescriptor.Version != 0 || header.EventDescriptor.Opcode != 0 {
        increment(&REJECTED);
        return;
    }
    let class = if header.ProcessId == std::process::id() {
        0
    } else if header.ProcessId == 4 {
        1
    } else {
        2
    };
    increment(&COUNTS[base + class]);
}

fn sample(
    keyword: u64,
    action: impl FnOnce() -> io::Result<()>,
) -> io::Result<([u32; 6], io::Result<()>)> {
    for value in &COUNTS {
        value.store(0, Ordering::Relaxed);
    }
    REJECTED.store(0, Ordering::Relaxed);
    let (loss, result) =
        crate::etw_probe::interval(&DXGKRNL, [1073, 1078], None, keyword, Some(record), action)?;
    let counts = std::array::from_fn(|index| COUNTS[index].load(Ordering::Relaxed));
    let rejected = REJECTED.load(Ordering::Relaxed);
    println!(
        "DXGI lifecycle headers (create fixture/System/other, destroy fixture/System/other): {counts:?}; loss={loss:?}; rejected={rejected}"
    );
    if loss != (0, 0, 0) || rejected != 0 {
        return Err(io::Error::other("DXGI ETW interval incomplete"));
    }
    Ok((counts, result))
}

#[test]
#[ignore = "explicitly authorized disposable Windows CI fixture only"]
fn controlled_dxgi_lifecycle() {
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    let keyword = u64::from_str_radix(
        &std::env::var("TRIVZOR_CI_DXGI_KEYWORD").expect("validated provider keyword"),
        16,
    )
    .expect("numeric keyword");
    assert_ne!(keyword, 0);
    assert_eq!(keyword & 0xffff_0000_0000_0000, 0);
    // Establish a real output before enabling any kernel graphics telemetry.
    if let Err(error) = open_output() {
        assert!(
            unavailable(&error),
            "unexpected graphics preflight: {error}"
        );
        println!("DXGI lifecycle experiment INCONCLUSIVE: graphics preflight {error}");
        return;
    }
    let (control, result) =
        sample(keyword, || open_output().map(drop)).expect("device-only control interval");
    result.expect("device-only control");
    assert_eq!(control[0], 0, "device-only control emitted fixture create");
    assert_eq!(control[3], 0, "device-only control emitted fixture destroy");

    let (positive, result) = sample(keyword, create_and_release).expect("duplication interval");
    if let Err(error) = result {
        assert!(
            unavailable(&error),
            "unexpected DuplicateOutput result: {error}"
        );
        println!("DXGI lifecycle experiment INCONCLUSIVE: DuplicateOutput {error}");
        return;
    }
    println!("DuplicateOutput interface created and released; no frame acquired.");
    assert!(
        positive[..3].iter().any(|count| *count > 0)
            && positive[3..].iter().any(|count| *count > 0),
        "successful API action lacks lifecycle observations"
    );
    println!("DXGI lifecycle header candidates observed; attribution and linkage unverified.");
}
