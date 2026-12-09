// Embed the canonical ICO and version information without an SDK compiler or crate.
// The Microsoft .res format uses ordinal types/names and DWORD alignment.
use std::{env, fs, path::PathBuf};

const ICO: &[u8] = include_bytes!("../../assets/brand/app-icon.ico");
const APP_ICON_ID: u16 = 101;
const TRAY_ICON_ID: u16 = 102;
const TRAY_ICO: &[u8] = include_bytes!("../../assets/brand/tray-degraded.ico");
const SIZES: [u8; 4] = [16, 32, 48, 0]; // 0 encodes 256 in an ICO directory.

fn resource(out: &mut Vec<u8>, kind: u16, id: u16, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&32u32.to_le_bytes());
    for value in [0xffff, kind, 0xffff, id] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes()); // data version
    out.extend_from_slice(&(if kind == 0 { 0u16 } else { 0x1030 }).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // neutral language
    out.extend_from_slice(&0u32.to_le_bytes()); // version
    out.extend_from_slice(&0u32.to_le_bytes()); // characteristics
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn align(out: &mut Vec<u8>) {
    out.resize(out.len().next_multiple_of(4), 0);
}

fn utf16(value: &str) -> Vec<u8> {
    value
        .encode_utf16()
        .chain(Some(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

// VERSIONINFO lengths include the header, UTF-16 key, padding, value and
// children; text values count UTF-16 code units, binary values count bytes.
fn version_block(key: &str, kind: u16, value: &[u8], children: &[Vec<u8>]) -> Vec<u8> {
    let mut block = vec![0u8; 2];
    let value_length = if kind == 1 {
        assert_eq!(value.len() % 2, 0);
        value.len() / 2
    } else {
        value.len()
    };
    block.extend_from_slice(
        &u16::try_from(value_length)
            .expect("version value length")
            .to_le_bytes(),
    );
    block.extend_from_slice(&kind.to_le_bytes());
    block.extend_from_slice(&utf16(key));
    align(&mut block);
    block.extend_from_slice(value);
    for child in children {
        align(&mut block);
        block.extend_from_slice(child);
    }
    let length = u16::try_from(block.len()).expect("version block length");
    block[..2].copy_from_slice(&length.to_le_bytes());
    block
}

fn version_info() -> Vec<u8> {
    let version = env::var("CARGO_PKG_VERSION").expect("Cargo package version");
    let component = |name| {
        env::var(name)
            .expect("Cargo version component")
            .parse::<u16>()
            .expect("Windows version components must fit u16")
    };
    assert!(
        env::var("CARGO_PKG_VERSION_PRE")
            .expect("Cargo prerelease")
            .is_empty()
    );
    let major = component("CARGO_PKG_VERSION_MAJOR");
    let minor = component("CARGO_PKG_VERSION_MINOR");
    let patch = component("CARGO_PKG_VERSION_PATCH");
    let ms = (u32::from(major) << 16) | u32::from(minor);
    let ls = u32::from(patch) << 16;
    let fixed = [
        0xfeef04bdu32, // VS_FIXEDFILEINFO signature
        0x00010000,    // structure version
        ms,
        ls, // file version
        ms,
        ls, // product version
        0x3f,
        0,          // file flags mask and flags
        0x00040004, // VOS_NT_WINDOWS32
        1,
        0, // VFT_APP, no subtype
        0,
        0, // no build timestamp
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect::<Vec<_>>();
    let gui = env::var_os("CARGO_FEATURE_GUI_SUBSYSTEM").is_some();
    let (description, filename, internal) = if gui {
        (
            "Trivzor - Personal Security & Privacy Monitor",
            "trivzor.exe",
            "trivzor",
        )
    } else {
        (
            "Trivzor - Command-line diagnostics",
            "trivzor-cli.exe",
            "trivzor-cli",
        )
    };
    let copyright = "Copyright (c) 2026 Stanley Lloyd";
    let strings = [
        ("CompanyName", "Stanley Lloyd"),
        ("FileDescription", description),
        ("FileVersion", version.as_str()),
        ("InternalName", internal),
        ("LegalCopyright", copyright),
        ("OriginalFilename", filename),
        ("ProductName", "Trivzor"),
        ("ProductVersion", version.as_str()),
    ]
    .into_iter()
    .map(|(key, value)| version_block(key, 1, &utf16(value), &[]))
    .collect::<Vec<_>>();
    // One English (US), Unicode string table and its matching translation.
    let table = version_block("040904B0", 1, &[], &strings);
    let string_info = version_block("StringFileInfo", 1, &[], &[table]);
    let translation = version_block("Translation", 0, &[0x09, 0x04, 0xb0, 0x04], &[]);
    let var_info = version_block("VarFileInfo", 1, &[], &[translation]);
    version_block("VS_VERSION_INFO", 0, &fixed, &[string_info, var_info])
}

fn icon_group(res: &mut Vec<u8>, ico: &[u8], sizes: &[u8], first_id: u16, group_id: u16) {
    assert_eq!(
        &ico[..6],
        &[0, 0, 1, 0, sizes.len() as u8, 0],
        "unexpected ICO header"
    );
    let mut group = ico[..6].to_vec();
    let mut expected_offset = 6 + sizes.len() * 16;
    for (index, size) in sizes.iter().copied().enumerate() {
        let start = 6 + index * 16;
        let entry = &ico[start..start + 16];
        assert_eq!(&entry[..8], &[size, size, 0, 0, 1, 0, 32, 0]);
        let length = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
        let offset = u32::from_le_bytes(entry[12..16].try_into().unwrap()) as usize;
        assert_eq!(offset, expected_offset, "unexpected ICO frame offset");
        let end = offset.checked_add(length).expect("ICO frame overflow");
        let frame = ico.get(offset..end).expect("truncated ICO frame");
        assert!(
            frame.starts_with(b"\x89PNG\r\n\x1a\n"),
            "expected lossless PNG"
        );
        let id = first_id + index as u16;
        resource(res, 3, id, frame); // RT_ICON
        group.extend_from_slice(&entry[..12]);
        group.extend_from_slice(&id.to_le_bytes());
        expected_offset = end;
    }
    assert_eq!(expected_offset, ico.len(), "unexpected trailing icon data");
    resource(res, 14, group_id, &group); // RT_GROUP_ICON
}

fn main() {
    println!("cargo:rerun-if-changed=../../assets/brand/app-icon.ico");
    println!("cargo:rerun-if-changed=../../assets/brand/tray-degraded.ico");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
    {
        return;
    }
    let mut res = Vec::new();
    resource(&mut res, 0, 0, &[]); // required null resource header
    icon_group(&mut res, ICO, &SIZES, 1, APP_ICON_ID);
    icon_group(&mut res, TRAY_ICO, &[16, 32, 48], 5, TRAY_ICON_ID);
    resource(&mut res, 16, 1, &version_info()); // RT_VERSION
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join("trivzor-native.res");
    fs::write(&output, res).expect("write native resources");
    println!("cargo:rustc-link-arg-bins={}", output.display());
}
