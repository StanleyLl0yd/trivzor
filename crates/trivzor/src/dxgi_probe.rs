//! Test-only DXGI object lifecycle, without any frame acquisition or pixel access.
use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::{io, ptr};
use windows_sys::core::GUID;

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
    let scope = crate::dxgi_manifest::scope().expect("native manifest scope");
    assert_eq!(
        scope.keyword(),
        keyword,
        "native and independent manifest keywords differ"
    );
    // Establish a real output before enabling any kernel graphics telemetry.
    if let Err(error) = open_output() {
        assert!(
            unavailable(&error),
            "unexpected graphics preflight: {error}"
        );
        println!("DXGI lifecycle experiment INCONCLUSIVE: graphics preflight {error}");
        return;
    }
    let (control, result) = crate::dxgi_sensor::sample(&scope, || open_output().map(drop))
        .expect("device-only control interval");
    result.expect("device-only control");
    assert_eq!(control[0], 0, "device-only control emitted fixture create");
    assert_eq!(control[3], 0, "device-only control emitted fixture destroy");

    let (positive, result) =
        crate::dxgi_sensor::sample(&scope, create_and_release).expect("duplication interval");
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
