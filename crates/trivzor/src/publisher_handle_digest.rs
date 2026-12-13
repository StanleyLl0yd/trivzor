//! Test-only independent file-handle digest and signed-message experiment.
use super::{HANDLE, wide};
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::mem::{offset_of, size_of};
use std::os::windows::io::AsRawHandle;
use std::{ptr, slice};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminReleaseContext,
};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_VERIFY_MESSAGE_PARA, CryptDecodeObject, CryptVerifyMessageSignature, PKCS_7_ASN_ENCODING,
    X509_ASN_ENCODING,
};
use windows_sys::Win32::Security::WinTrust::{
    SPC_INDIRECT_DATA_CONTENT, SPC_INDIRECT_DATA_CONTENT_STRUCT, WIN_CERT_REVISION_2_0,
    WIN_CERT_TYPE_PKCS_SIGNED_DATA, WIN_CERTIFICATE,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    ImageEnumerateCertificates, ImageGetCertificateData, ImageGetCertificateHeader,
};

const MAX_CERT: usize = 1024 * 1024;
const MAX_CONTENT: usize = 64 * 1024;
const ENCODING: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

struct Catalog(isize);

impl Drop for Catalog {
    fn drop(&mut self) {
        // SAFETY: this context is uniquely owned.
        unsafe { CryptCATAdminReleaseContext(self.0, 0) };
    }
}

fn hash(file: &File) -> Option<[u8; 32]> {
    let algorithm = wide("SHA256");
    let mut raw = 0;
    // SAFETY: writable output, bounded NUL-terminated algorithm, default subsystem.
    if unsafe {
        CryptCATAdminAcquireContext2(&mut raw, ptr::null(), algorithm.as_ptr(), ptr::null(), 0)
    } == 0
    {
        return None;
    }
    let catalog = Catalog(raw);
    let mut bytes = [0; 32];
    let mut length = bytes.len() as u32;
    let mut reader = file;
    reader.seek(SeekFrom::Start(0)).ok()?;
    // SAFETY: live file/context and fixed writable hash buffer.
    if unsafe {
        CryptCATAdminCalcHashFromFileHandle2(
            catalog.0,
            file.as_raw_handle() as HANDLE,
            &mut length,
            bytes.as_mut_ptr(),
            0,
        )
    } == 0
        || length as usize != bytes.len()
    {
        return None;
    }
    Some(bytes)
}

// Invoked only by the single hosted signed-fixture test, sequentially.
// ImageHlp is not thread safe. No caller-supplied path or provider registration.
fn embedded_message(file: &File) -> Option<Vec<u8>> {
    let mut reader = file;
    reader.seek(SeekFrom::Start(0)).ok()?;
    let handle = file.as_raw_handle() as HANDLE;
    let mut count = 0;
    let mut indices = [0; 4];
    // SAFETY: live handle and fixed writable outputs.
    if unsafe {
        ImageEnumerateCertificates(
            handle,
            WIN_CERT_TYPE_PKCS_SIGNED_DATA as u16,
            &mut count,
            indices.as_mut_ptr(),
            indices.len() as u32,
        )
    } == 0
        || count != 1
    {
        return None;
    }
    let mut header = WIN_CERTIFICATE::default();
    // SAFETY: writable initialized certificate header.
    if unsafe { ImageGetCertificateHeader(handle, indices[0], &mut header) } == 0 {
        return None;
    }
    let offset = offset_of!(WIN_CERTIFICATE, bCertificate);
    let size = header.dwLength as usize;
    if size <= offset
        || size > MAX_CERT
        || u32::from(header.wRevision) != WIN_CERT_REVISION_2_0
        || u32::from(header.wCertificateType) != WIN_CERT_TYPE_PKCS_SIGNED_DATA
    {
        return None;
    }
    let mut storage = vec![0u32; size.div_ceil(size_of::<u32>())];
    let mut length = size as u32;
    // SAFETY: aligned allocation of at least size bytes, bounded length.
    if unsafe {
        ImageGetCertificateData(handle, indices[0], storage.as_mut_ptr().cast(), &mut length)
    } == 0
        || length as usize != size
    {
        return None;
    }
    // SAFETY: fully initialized allocation, size is within its capacity.
    let bytes = unsafe { slice::from_raw_parts(storage.as_ptr().cast::<u8>(), size) };
    if u32::from_le_bytes(bytes[..4].try_into().ok()?) != header.dwLength
        || u16::from_le_bytes(bytes[4..6].try_into().ok()?) != header.wRevision
        || u16::from_le_bytes(bytes[6..8].try_into().ok()?) != header.wCertificateType
    {
        return None;
    }
    Some(bytes[offset..].to_vec())
}

fn signed_content(message: &[u8]) -> Option<Vec<u8>> {
    let para = CRYPT_VERIFY_MESSAGE_PARA {
        cbSize: size_of::<CRYPT_VERIFY_MESSAGE_PARA>() as u32,
        dwMsgAndCertEncodingType: ENCODING,
        ..Default::default()
    };
    let mut content = vec![0u8; MAX_CONTENT];
    let mut length = content.len() as u32;
    // SAFETY: bounded input and output buffers, initialized parameters.
    // Verifies the message signature only, not signer trust or file binding.
    if unsafe {
        CryptVerifyMessageSignature(
            &para,
            0,
            message.as_ptr(),
            u32::try_from(message.len()).ok()?,
            content.as_mut_ptr(),
            &mut length,
            ptr::null_mut(),
        )
    } == 0
        || length == 0
        || length as usize > content.len()
    {
        return None;
    }
    content.truncate(length as usize);
    Some(content)
}

fn signed_sha256(content: &[u8]) -> Option<[u8; 32]> {
    let mut storage = vec![0usize; MAX_CONTENT / size_of::<usize>()];
    let mut length = MAX_CONTENT as u32;
    // SAFETY: aligned initialized output, bounded input and output lengths.
    if unsafe {
        CryptDecodeObject(
            ENCODING,
            SPC_INDIRECT_DATA_CONTENT_STRUCT,
            content.as_ptr(),
            u32::try_from(content.len()).ok()?,
            0,
            storage.as_mut_ptr().cast(),
            &mut length,
        )
    } == 0
        || (length as usize) < size_of::<SPC_INDIRECT_DATA_CONTENT>()
        || length as usize > MAX_CONTENT
    {
        return None;
    }
    // SAFETY: native decoder succeeded; output is aligned and contains the struct.
    let data = unsafe { &*storage.as_ptr().cast::<SPC_INDIRECT_DATA_CONTENT>() };
    // SAFETY: the initialized allocation has at least length bytes.
    let bytes = unsafe { slice::from_raw_parts(storage.as_ptr().cast::<u8>(), length as usize) };
    let base = bytes.as_ptr() as usize;
    let inside = |raw: *const u8, size: usize| {
        let start = (raw as usize).checked_sub(base)?;
        bytes.get(start..start.checked_add(size)?)
    };
    let pe_oid = b"1.3.6.1.4.1.311.2.1.15\0";
    let sha256_oid = b"2.16.840.1.101.3.4.2.1\0";
    if inside(data.Data.pszObjId, pe_oid.len())? != pe_oid
        || inside(data.DigestAlgorithm.pszObjId, sha256_oid.len())? != sha256_oid
        || data.Digest.cbData != 32
    {
        return None;
    }
    inside(data.Digest.pbData, 32)?.try_into().ok()
}

pub(super) fn compare_fixtures(signed: &File, damaged: &File) {
    let good_hash = hash(signed).expect("native SHA256 catalog hash for signed fixture");
    let bad_hash = hash(damaged).expect("native SHA256 catalog hash for damaged fixture");
    assert_ne!(good_hash, bad_hash);
    let good_message = embedded_message(signed).expect("handle-only signed fixture certificate");
    let bad_message = embedded_message(damaged).expect("handle-only damaged fixture certificate");
    assert_eq!(good_message, bad_message);
    let content = signed_content(&good_message).expect("native embedded message signature");
    let expected = signed_sha256(&content).expect("native decoded SHA256 PE indirect digest");
    assert_eq!(good_hash, expected);
    assert_ne!(bad_hash, expected);
    println!(
        "Handle-only SHA256 PE binding: signed match, damaged mismatch, embedded message unchanged; no trust-policy or concurrent-mutation proof"
    );
}
