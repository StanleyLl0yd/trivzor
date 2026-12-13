//! Hosted-fixture-only acquisition and Authenticode binding experiment.
#![cfg(test)]
#[path = "publisher_handle_digest.rs"]
mod handle_digest;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::mem::size_of;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::ptr;
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_OPEN, FILE_OPEN_NO_RECALL, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
    NtCreateFile,
};
use windows_sys::Win32::Foundation::{HANDLE, UNICODE_STRING};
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
    FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_TYPE_DISK,
    GetDriveTypeW, GetFileType, GetVolumeNameForVolumeMountPointW, SYNCHRONIZE,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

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
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED_KIND {
        eprintln!("publisher fixture: drive is not fixed");
        return None;
    }
    // SAFETY: bounded NUL-terminated drive root, writable output.
    if unsafe {
        GetVolumeNameForVolumeMountPointW(root.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32)
    } == 0
    {
        eprintln!(
            "publisher fixture: volume lookup failed, Win32={:?}",
            std::io::Error::last_os_error().raw_os_error()
        );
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

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
const OBJ_CASE_INSENSITIVE_FLAG: u32 = 0x40;
const OBJ_DONT_REPARSE_FLAG: u32 = 0x1000;

// Relative opens use exactly one component and a live directory handle.
fn open_component(parent: &File, name: &str, directory: bool) -> Option<File> {
    if name.is_empty() || name.contains(['\\', '/', ':']) || name.ends_with(['.', ' ']) {
        return None;
    }
    let mut units: Vec<u16> = name.encode_utf16().collect();
    let length = u16::try_from(units.len().checked_mul(2)?).ok()?;
    let object_name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: units.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle() as HANDLE,
        ObjectName: &object_name,
        Attributes: OBJ_CASE_INSENSITIVE_FLAG | OBJ_DONT_REPARSE_FLAG,
        ..Default::default()
    };
    let mut raw = ptr::null_mut();
    let mut io = IO_STATUS_BLOCK::default();
    let access = FILE_READ_ATTRIBUTES
        | SYNCHRONIZE
        | if directory {
            FILE_TRAVERSE
        } else {
            FILE_READ_DATA
        };
    // FILE_DIRECTORY_FILE does not document compatibility with
    // FILE_OPEN_REPARSE_POINT. Check the type on the acquired handle instead.
    let options = FILE_OPEN_REPARSE_POINT | FILE_OPEN_NO_RECALL | FILE_SYNCHRONOUS_IO_NONALERT;
    // SAFETY: counted UTF-16 name, live optional parent, synchronous open,
    // initialized output, existing objects only, read access and full sharing.
    let status = unsafe {
        NtCreateFile(
            &mut raw,
            access,
            &attributes,
            &mut io,
            ptr::null(),
            0,
            SHARE_ALL,
            FILE_OPEN,
            options,
            ptr::null(),
            0,
        )
    };
    if status != 0 || raw.is_null() {
        eprintln!(
            "publisher fixture: relative open failed, directory={directory}, NTSTATUS=0x{:08x}",
            status as u32
        );
        return None;
    }
    // SAFETY: successful native open returned an owned file handle.
    let file = unsafe { File::from_raw_handle(raw) };
    // SAFETY: live owned handle; GetFileType does not dereference user memory.
    if unsafe { GetFileType(file.as_raw_handle() as HANDLE) } != FILE_TYPE_DISK
        || !admissible(&file, directory)
    {
        eprintln!(
            "publisher fixture: relative handle metadata/type rejected, directory={directory}"
        );
        return None;
    }
    Some(file)
}

// A volume GUID with its trailing separator names the filesystem root for
// CreateFileW. Use the standard Win32 directory-open path only for this root.
fn open_root(root: &str) -> Option<File> {
    let volume = local_volume(root)?;
    let file = match OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE)
        .share_mode(SHARE_ALL)
        .custom_flags(
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL,
        )
        .open(&volume)
    {
        Ok(file) => file,
        Err(error) => {
            eprintln!(
                "publisher fixture: root open failed, Win32={:?}",
                error.raw_os_error()
            );
            return None;
        }
    };
    // SAFETY: live owned handle, scalar query.
    if unsafe { GetFileType(file.as_raw_handle() as HANDLE) } != FILE_TYPE_DISK
        || !admissible(&file, true)
    {
        eprintln!("publisher fixture: root handle metadata/type rejected");
        return None;
    }
    Some(file)
}

fn acquire(path: &str) -> Option<File> {
    let (root, parts) = components(path)?;
    let mut parent = open_root(root)?;
    for (index, part) in parts.iter().enumerate() {
        let Some(next) = open_component(&parent, part, index + 1 < parts.len()) else {
            eprintln!("publisher fixture: acquisition failed at component {index}");
            return None;
        };
        parent = next;
    }
    Some(parent)
}

// SAFETY: the returned certificate pointer is borrowed from live provider state.
unsafe fn provider_certificate(state: HANDLE) -> Option<*const windows_sys::Win32::Security::Cryptography::CERT_CONTEXT> {
    // SAFETY: caller keeps the verified WinTrust state alive.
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
        Some((*cert).pCert)
    }
}

fn subject_name(state: HANDLE) -> Option<String> {
    // SAFETY: returned pointers are borrowed from the live WinTrust state.
    unsafe {
        let cert = provider_certificate(state)?;
        let count = CertGetNameStringW(
            cert,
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
            cert,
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

// Only call on a known test fixture; a path and handle do not establish
// production-safe WinTrust binding.
fn verify_fixture(path: &str, file: &File) -> Status {
    let path = wide(path);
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
    // SAFETY: initialized structures, fixture path and owned file handle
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
    } else if matches!(result as u32, 0x800b0100 | 0x80096010) {
        Status::NotVerified
    } else {
        Status::Unavailable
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
        let file = acquire(path).expect("handle-relative owned test image");
        assert_eq!(verify_fixture(path, &file), Status::NotVerified);
    }

    #[test]
    #[ignore = "requires hosted signed fixture"]
    fn native_signed_fixture() {
        let path = std::env::var("TRIVZOR_CI_SIGNED_FIXTURE").expect("signed fixture path");
        let signed = acquire(&path).expect("handle-relative signed fixture");
        assert!(
            matches!(verify_fixture(&path, &signed), Status::Verified(ref subject) if subject == "Microsoft Corporation"),
            "known signed fixture did not yield expected certificate subject"
        );
        let root = std::env::temp_dir().join(format!(
            "trivzor-publisher-fixture-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).expect("new owned fixture directory");
        let fixture = Fixture(root);
        let original = fixture.0.join("original");
        let moved = fixture.0.join("moved");
        std::fs::create_dir(&original).unwrap();
        let directory = acquire_directory(original.to_str().unwrap()).expect("owned directory");
        std::fs::rename(&original, &moved).expect("rename with fully shared directory");
        std::fs::create_dir(&original).unwrap();
        std::fs::write(original.join("sample.exe"), b"replacement").unwrap();
        std::fs::write(moved.join("sample.exe"), b"original").unwrap();
        let mut file = open_component(&directory, "sample.exe", false).unwrap();
        let mut bytes = Vec::new();
        (&mut file).take(16).read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"original");
        let old_file = moved.join("sample.exe");
        let renamed_file = moved.join("renamed.exe");
        let mut writer = OpenOptions::new()
            .write(true)
            .share_mode(SHARE_ALL)
            .open(&old_file)
            .expect("concurrent write access");
        writer.write_all(b"changed!").expect("concurrent write");
        drop(writer);
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut bytes = [0; 8];
        file.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"changed!");
        std::fs::rename(&old_file, &renamed_file).expect("concurrent file rename");
        std::fs::remove_file(&renamed_file).expect("concurrent file delete");
        drop(file);
        drop(directory);
        assert!(!renamed_file.exists());
        let link = fixture.0.join("link");
        std::os::windows::fs::symlink_dir(&original, &link).expect("hosted reparse fixture");
        assert!(acquire(link.join("sample.exe").to_str().unwrap()).is_none());
        std::fs::remove_dir(&link).unwrap();
        let link = fixture.0.join("link.exe");
        std::os::windows::fs::symlink_file(original.join("sample.exe"), &link)
            .expect("hosted final-component reparse fixture");
        assert!(acquire(link.to_str().unwrap()).is_none());
        std::fs::remove_file(&link).unwrap();
        assert!(acquire(fixture.0.join("missing.exe").to_str().unwrap()).is_none());

        // Copy only the explicitly known hosted fixture, never a sampled application.
        let mut signed = signed;
        signed.seek(SeekFrom::Start(0)).unwrap();
        let mut bytes = Vec::new();
        (&mut signed)
            .take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.len() as u64 <= MAX_BYTES && bytes.len() > 0x40);
        let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
        assert!(pe > 0x40 && pe < bytes.len());
        bytes[0x40] ^= 1;
        let damaged_path = fixture.0.join("damaged.exe");
        std::fs::write(&damaged_path, bytes).unwrap();
        let damaged_path = damaged_path.to_str().unwrap();
        let damaged = acquire(damaged_path).unwrap();
        assert_eq!(verify_fixture(damaged_path, &damaged), Status::NotVerified);
        handle_digest::compare_fixtures(&signed, &damaged);

        let unsigned_path = std::env::current_exe().unwrap();
        let unsigned_path = unsigned_path.to_str().unwrap();
        let unsigned = acquire(unsigned_path).unwrap();
        // Contradictory inputs are diagnostic only. Even a handle-following
        // result does not prove a supported, race-safe production contract.
        let follows_signed_handle = matches!(
            verify_fixture(unsigned_path, &signed),
            Status::Verified(ref subject) if subject == "Microsoft Corporation"
        );
        let follows_signed_name = matches!(verify_fixture(&path, &unsigned), Status::Verified(_));
        println!(
            "WinTrust contradictory fixture inputs: signed_handle={follows_signed_handle} signed_name={follows_signed_name}; production binding unproven"
        );
    }

    struct Fixture(std::path::PathBuf);

    impl Drop for Fixture {
        fn drop(&mut self) {
            // Hosted-only freshly created tree; Windows remove_dir_all does not
            // traverse directory symlinks. No foreign file is changed.
            if let Err(error) = std::fs::remove_dir_all(&self.0)
                && !std::thread::panicking()
            {
                panic!("owned publisher fixture cleanup failed: {error}");
            }
        }
    }

    fn acquire_directory(path: &str) -> Option<File> {
        let (root, parts) = components(path)?;
        let mut parent = open_root(root)?;
        for part in parts {
            parent = open_component(&parent, part, true)?;
        }
        Some(parent)
    }
}
