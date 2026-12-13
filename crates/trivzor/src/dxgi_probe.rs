//! Hosted-only DXGI lifecycle and one opaque frame-resource fixture; no pixel access.
use std::ffi::c_void;
use std::io::{Read, Write};
use std::mem::{offset_of, size_of};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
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

// SDK IDXGIOutputDuplication: GetDesc, AcquireNextFrame, four metadata/map
// methods, UnMapDesktopSurface, ReleaseFrame. No callable pixel methods.
#[repr(C)]
struct Duplication {
    object: Object,
    get_desc: usize,
    acquire: unsafe extern "system" fn(*mut c_void, u32, *mut FrameInfo, *mut *mut c_void) -> i32,
    unused: [usize; 5],
    release_frame: unsafe extern "system" fn(*mut c_void) -> i32,
}

#[repr(C)]
#[derive(Default)]
struct FrameInfo {
    last_present: i64,
    last_mouse_update: i64,
    accumulated_frames: u32,
    rects_coalesced: i32,
    protected_content_masked: i32,
    pointer_x: i32,
    pointer_y: i32,
    pointer_visible: i32,
    metadata_size: u32,
    pointer_shape_size: u32,
}

const _: () = {
    assert!(size_of::<FrameInfo>() == 48);
    assert!(offset_of!(FrameInfo, metadata_size) == 40);
    assert!(offset_of!(Duplication, acquire) == size_of::<[usize; 8]>());
    assert!(offset_of!(Duplication, release_frame) == 14 * size_of::<usize>());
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

fn frame_and_release() -> io::Result<()> {
    let (device, output) = open_output()?;
    let mut raw = ptr::null_mut();
    // SAFETY: live output and matching device, owned duplication interface.
    let status =
        unsafe { (output.table::<Output1>().duplicate_output)(output.0, device.0, &mut raw) };
    let duplication = Com::from_result(status, raw)?;
    let mut info = FrameInfo::default();
    let mut resource = ptr::null_mut();
    // SAFETY: exact SDK ABI, bounded 500 ms wait, initialized outputs.
    // The returned resource is opaque; never map, copy, inspect or save it.
    let status = unsafe {
        (duplication.table::<Duplication>().acquire)(duplication.0, 500, &mut info, &mut resource)
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    let frame = Com::from_result(0, resource);
    let acquired = frame.is_ok();
    drop(frame);
    // SAFETY: AcquireNextFrame succeeded; release once even if resource was null.
    let status = unsafe { (duplication.table::<Duplication>().release_frame)(duplication.0) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    if !acquired {
        return Err(io::Error::other("missing acquired frame resource"));
    }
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
    controlled_external_process(&scope);
    controlled_external_frame();
}

struct FixtureChild(Child);

impl Drop for FixtureChild {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn external_interval(
    scope: &crate::dxgi_manifest::Scope,
    mode: &str,
) -> io::Result<([u32; 6], io::Result<()>)> {
    let child = Command::new(std::env::current_exe()?)
        .args(["--exact", "dxgi_probe::external_fixture_child", "--ignored"])
        .env("TRIVZOR_CI_DXGI_CHILD", mode)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let mut child = FixtureChild(child);
    let pid = child.0.id();
    crate::dxgi_sensor::sample_for(scope, pid, || {
        let mut input = child
            .0
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("missing fixture control pipe"))?;
        input.write_all(&[1])?;
        drop(input);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = child.0.try_wait()? {
                if status.success() {
                    return Ok(());
                }
                return Err(io::Error::from_raw_os_error(status.code().unwrap_or(-1)));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "DXGI child timeout",
                ));
            }
            thread::sleep(Duration::from_millis(20));
        }
    })
}

fn controlled_external_process(scope: &crate::dxgi_manifest::Scope) {
    let (control, result) = external_interval(scope, "device").expect("external control interval");
    if result.as_ref().is_err_and(|e| e.raw_os_error() == Some(77)) {
        println!("External DXGI lifecycle INCONCLUSIVE: child graphics unavailable");
        return;
    }
    result.expect("external device-only control");
    assert_eq!((control[0], control[3]), (0, 0));
    let (positive, result) =
        external_interval(scope, "duplicate").expect("external duplication interval");
    if result.as_ref().is_err_and(|e| e.raw_os_error() == Some(77)) {
        println!("External DXGI lifecycle INCONCLUSIVE: child duplication unavailable");
        return;
    }
    result.expect("external duplication action");
    assert_eq!((positive[0], positive[3]), (1, 1));
    println!(
        "External DXGI lifecycle: device-only target=0/0, duplicate target=1/1; no name or signer filter, no frames acquired"
    );
}

fn controlled_external_frame() {
    let scope = match crate::dxgi_manifest::frame_scope() {
        Ok(scope) => scope,
        Err(_) => {
            println!("External DXGI frame experiment INCONCLUSIVE: unsupported frame schema");
            return;
        }
    };
    let (control, result) =
        external_interval(&scope, "duplicate").expect("frame lifecycle-only control interval");
    if result.as_ref().is_err_and(|e| e.raw_os_error() == Some(77)) {
        println!("External DXGI frame experiment INCONCLUSIVE: control unavailable");
        return;
    }
    result.expect("frame lifecycle-only control");
    let (positive, result) = external_interval(&scope, "frame").expect("external frame interval");
    let outcome = match result {
        Ok(()) => "acquired-and-released",
        Err(error) if error.raw_os_error() == Some(78) => "wait-timeout",
        Err(error) if error.raw_os_error() == Some(77) => "unavailable",
        Err(error) => panic!("unexpected external frame action: {error}"),
    };
    println!(
        "External DXGI frame experiment: API={outcome}; lifecycle-only target={}/{}; frame target={}/{}; no pixel access",
        control[0], control[3], positive[0], positive[3]
    );
    if outcome == "acquired-and-released"
        && (control[0], control[3]) == (0, 0)
        && positive[0] > 0
        && positive[3] > 0
    {
        println!(
            "External DXGI frame header association observed; not an event-level outcome oracle"
        );
    } else {
        println!("External DXGI frame association INCONCLUSIVE; no coverage claim");
    }
}

#[test]
#[ignore = "owned child of controlled hosted DXGI test only"]
fn external_fixture_child() {
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    assert_eq!(
        std::env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted")
    );
    let mode = std::env::var("TRIVZOR_CI_DXGI_CHILD").expect("fixture action");
    let mut gate = [0];
    io::stdin().read_exact(&mut gate).expect("parent control");
    assert_eq!(gate, [1]);
    let result = match mode.as_str() {
        "device" => open_output().map(drop),
        "duplicate" => create_and_release(),
        "frame" => frame_and_release(),
        _ => panic!("invalid fixture action"),
    };
    if let Err(error) = result {
        if mode == "frame" && error.raw_os_error().map(|value| value as u32) == Some(0x887a0027) {
            std::process::exit(78);
        }
        if unavailable(&error) {
            std::process::exit(77);
        }
        panic!("unexpected fixture graphics error: {error}");
    }
}
