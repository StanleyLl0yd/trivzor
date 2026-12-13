//! Bounded cache-only Authenticode evidence for sampled on-disk files.
use std::fs::{File, OpenOptions};
use std::mem::size_of;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::Cryptography::{
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
};
use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOCATION_CHECK_NONE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrust,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
    GetDriveTypeW, GetVolumeNameForVolumeMountPointW,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

const MAX_PATH_UNITS: usize = 1024;
const MAX_COMPONENTS: usize = 16;
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const DRIVE_FIXED_KIND: u32 = 3;
const RECALL_ATTRIBUTES: u32 = 0x0004_0000 | 0x0040_0000;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Status {
    Verified(String),
    NotVerified,
    Unavailable,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn components(path: &str) -> Option<(&str, Vec<&str>)> {
    let bytes = path.as_bytes();
    if bytes.len() < 4
        || path.encode_utf16().count() > MAX_PATH_UNITS
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || bytes[2] != b'\\'
    {
        return None;
    }
    let parts: Vec<_> = path[3..].split('\\').collect();
    if parts.len() > MAX_COMPONENTS
        || parts.iter().any(|part| {
            part.is_empty()
                || part.ends_with(['.', ' '])
                || part.chars().any(|c| {
                    c.is_control() || matches!(c, ':' | '/' | '*' | '?' | '"' | '<' | '>' | '|')
                })
        })
    {
        return None;
    }
    Some((&path[..3], parts))
}

fn local_volume(root: &str) -> Option<String> {
    let root = wide(root);
    let mut buffer = [0u16; 64];
    // SAFETY: bounded NUL-terminated drive root, writable output.
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED_KIND
        || unsafe {
            GetVolumeNameForVolumeMountPointW(
                root.as_ptr(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
            )
        } == 0
    {
        return None;
    }
    let end = buffer.iter().position(|v| *v == 0)?;
    let name = String::from_utf16(&buffer[..end]).ok()?;
    let guid = name.strip_prefix(r"\\?\Volume{")?.strip_suffix("}\\")?;
    if guid.len() != 36
        || !guid.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
        || unsafe { GetDriveTypeW(buffer.as_ptr()) } != DRIVE_FIXED_KIND
    {
        return None;
    }
    Some(name)
}

fn admissible(file: &File, directory: bool) -> bool {
    file.metadata().is_ok_and(|m| {
        m.file_attributes()
            & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE | RECALL_ATTRIBUTES)
            == 0
            && if directory {
                m.is_dir()
            } else {
                m.is_file() && m.len() > 0 && m.len() <= MAX_BYTES
            }
    })
}

// Hold read-only handles during verification, reject sharing conflicts.
// This is not a guarantee against privileged filesystem/filter mutation.
fn local_file(path: &str) -> Option<(String, Vec<File>, File)> {
    let (root, parts) = components(path)?;
    let mut path = local_volume(root)?;
    let mut guards = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        path.push_str(part);
        let directory = index + 1 < parts.len();
        let guard = OpenOptions::new()
            .access_mode(if directory {
                FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES
            } else {
                FILE_READ_ATTRIBUTES
            })
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(&path)
            .ok()?;
        if !admissible(&guard, directory) {
            return None;
        }
        guards.push(guard);
        if directory {
            path.push('\\');
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)
        .ok()?;
    if !admissible(&file, false) {
        return None;
    }
    Some((path, guards, file))
}

fn subject_name(state: HANDLE) -> Option<String> {
    // SAFETY: returned pointers are borrowed from the live WinTrust state.
    unsafe {
        let data = WTHelperProvDataFromStateData(state);
        if data.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(data, 0, 0, 0);
        if signer.is_null() || (*signer).csCertChain == 0 {
            return None;
        }
        let cert = WTHelperGetProvCertFromChain(signer, 0);
        if cert.is_null() || (*cert).pCert.is_null() {
            return None;
        }
        let count = CertGetNameStringW(
            (*cert).pCert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        ) as usize;
        let mut buffer = [0u16; 256];
        if !(2..=buffer.len()).contains(&count) {
            return None;
        }
        let written = CertGetNameStringW(
            (*cert).pCert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            ptr::null_mut(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
        ) as usize;
        if written != count || buffer[count - 1] != 0 {
            return None;
        }
        let name = String::from_utf16(&buffer[..count - 1]).ok()?;
        clean_subject(name)
    }
}

fn clean_subject(name: String) -> Option<String> {
    if name.trim().is_empty() || name.chars().any(|c| c.is_control()
        || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}')) {
        None
    } else {
        Some(name)
    }
}

fn verify_path(path: &str) -> Status {
    let Some((path, _guards, file)) = local_file(path) else {
        return Status::Unavailable;
    };
    let path = wide(&path);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path.as_ptr(),
        hFile: file.as_raw_handle() as HANDLE,
        pgKnownSubject: ptr::null_mut(),
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4,
        ..Default::default()
    };
    // SAFETY: initialized structures, path and owned file/ancestor handles
    // outlive both calls. No UI, cache-only retrieval. Close provider state.
    let result = unsafe {
        WinVerifyTrust(
            ptr::null_mut(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        )
    };
    let status = if result == 0 && !data.hWVTStateData.is_null() {
        subject_name(data.hWVTStateData).map_or(Status::Unavailable, Status::Verified)
    } else {
        Status::NotVerified
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: same live structures and file; close state after verification.
    let closed = unsafe {
        WinVerifyTrust(
            ptr::null_mut(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        )
    };
    if closed == 0 {
        status
    } else {
        Status::Unavailable
    }
}

fn image_path(process: &OwnedHandle) -> Option<String> {
    let mut buffer = [0u16; MAX_PATH_UNITS];
    let mut length = buffer.len() as u32;
    // SAFETY: owned process handle with query-only access; bounded writable buffer.
    if unsafe {
        QueryFullProcessImageNameW(
            process.as_raw_handle() as HANDLE,
            0,
            buffer.as_mut_ptr(),
            &mut length,
        )
    } == 0
        || length == 0
        || length as usize >= buffer.len()
    {
        return None;
    }
    String::from_utf16(&buffer[..length as usize]).ok()
}

pub(crate) fn sample(pid: u32, basename: &str) -> Status {
    if pid == 0 {
        return Status::Unavailable;
    }
    // SAFETY: only query-limited process access, no memory or token operations.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return Status::Unavailable;
    }
    // SAFETY: successful OpenProcess returned an owned handle.
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let Some(path) = image_path(&process) else {
        return Status::Unavailable;
    };
    if !path
        .rsplit('\\')
        .next()
        .is_some_and(|name| name.eq_ignore_ascii_case(basename))
    {
        return Status::Unavailable;
    }
    let status = verify_path(&path);
    if image_path(&process).as_deref() == Some(path.as_str()) {
        status
    } else {
        Status::Unavailable
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_and_subject_controls() {
        assert!(components(r"C:\Program Files\Tool\tool.exe").is_some());
        for path in [
            r"\\server\share\tool.exe",
            r"\\?\C:\tool.exe",
            r"C:tool.exe",
            r"C:\folder\..\tool.exe",
            r"C:\folder.\tool.exe",
            r"C:\tool.exe:stream",
            r"C:\folder\\tool.exe",
            "C:\\tool.exe\0",
        ] {
            assert!(components(path).is_none());
        }
        assert!(clean_subject("Vendor Ltd".into()).is_some());
        assert!(clean_subject("Vendor\nFake".into()).is_none());
        assert!(clean_subject("Vendor\u{202e}Fake".into()).is_none());
    }

    #[test]
    fn native_unsigned_owned_image() {
        let path = std::env::current_exe().unwrap();
        let path = path.to_str().unwrap();
        assert_eq!(verify_path(path), Status::NotVerified);
        assert_eq!(sample(0, "test.exe"), Status::Unavailable);
        assert_eq!(
            sample(std::process::id(), "not-the-test.exe"),
            Status::Unavailable
        );
    }

    #[test]
    #[ignore = "requires hosted signed fixture"]
    fn native_signed_fixture() {
        let path = std::env::var("TRIVZOR_CI_SIGNED_FIXTURE").expect("signed fixture path");
        assert!(
            matches!(verify_path(&path), Status::Verified(ref subject) if subject == "Microsoft Corporation"),
            "known signed fixture did not yield expected certificate subject"
        );
    }
}
