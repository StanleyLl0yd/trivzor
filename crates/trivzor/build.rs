// Embed the canonical checked-in ICO without an SDK resource compiler or crate.
// The Microsoft .res format uses ordinal types/names and DWORD alignment.
use std::{env, fs, path::PathBuf};

const ICO: &[u8] = include_bytes!("../../assets/brand/app-icon.ico");
const APP_ICON_ID: u16 = 101;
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

fn main() {
    println!("cargo:rerun-if-changed=../../assets/brand/app-icon.ico");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
    {
        return;
    }
    assert_eq!(&ICO[..6], &[0, 0, 1, 0, 4, 0], "unexpected ICO header");
    let mut res = Vec::new();
    resource(&mut res, 0, 0, &[]); // required null resource header
    let mut group = ICO[..6].to_vec();
    let mut expected_offset = 6 + SIZES.len() * 16;
    for (index, size) in SIZES.iter().copied().enumerate() {
        let start = 6 + index * 16;
        let entry = &ICO[start..start + 16];
        assert_eq!(&entry[..8], &[size, size, 0, 0, 1, 0, 32, 0]);
        let length = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
        let offset = u32::from_le_bytes(entry[12..16].try_into().unwrap()) as usize;
        assert_eq!(offset, expected_offset, "unexpected ICO frame offset");
        let end = offset.checked_add(length).expect("ICO frame overflow");
        let frame = ICO.get(offset..end).expect("truncated ICO frame");
        assert!(
            frame.starts_with(b"\x89PNG\r\n\x1a\n"),
            "expected lossless PNG"
        );
        let id = (index + 1) as u16;
        resource(&mut res, 3, id, frame); // RT_ICON
        group.extend_from_slice(&entry[..12]);
        group.extend_from_slice(&id.to_le_bytes());
        expected_offset = end;
    }
    assert_eq!(expected_offset, ICO.len(), "unexpected trailing icon data");
    resource(&mut res, 14, APP_ICON_ID, &group); // RT_GROUP_ICON
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join("trivzor-icon.res");
    fs::write(&output, res).expect("write native icon resource");
    println!("cargo:rustc-link-arg-bins={}", output.display());
}
