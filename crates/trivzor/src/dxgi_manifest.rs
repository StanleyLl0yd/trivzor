//! Read-only fixed privacy manifest checks. No tracing or event collection.
use std::mem::{offset_of, size_of};
use std::{io, ptr, slice};
use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, SECURITY_MAX_SID_SIZE, WELL_KNOWN_SID_TYPE,
    WinBuiltinAdministratorsSid, WinBuiltinPerfLoggingUsersSid, WinLocalServiceSid,
    WinLocalSystemSid, WinNetworkServiceSid,
};
use windows_sys::Win32::System::Diagnostics::Etw::{
    EVENT_DESCRIPTOR, EVENT_PROPERTY_INFO, PROVIDER_EVENT_INFO, TDH_INTYPE_UINT16,
    TDH_INTYPE_UINT32, TRACE_EVENT_INFO, TdhEnumerateManifestProviderEvents,
    TdhGetManifestEventInformation,
};
use windows_sys::core::GUID;

pub(crate) const DXGKRNL: GUID = GUID::from_u128(0x802ec45a_1e99_4b83_9920_87c98277ba9d);
pub(crate) const IDS: [u16; 2] = [1073, 1078];
const TASKS: [&str; 2] = ["OutputDuplicationCreate", "OutputDuplicationDestroy"];
const PROVIDER_KEYWORDS: u64 = 0x0000_ffff_ffff_ffff;
const MAX_METADATA: usize = 1024 * 1024;
const MAX_DESCRIPTORS: usize = 4096;
const WIN32K: GUID = GUID::from_u128(0x8c416c79_d49b_4f01_a467_e56d3aa8234c);

pub(crate) fn same_guid(left: &GUID, right: &GUID) -> bool {
    left.data1 == right.data1
        && left.data2 == right.data2
        && left.data3 == right.data3
        && left.data4 == right.data4
}

struct Metadata {
    words: Vec<u64>,
    used: usize,
}

impl Metadata {
    fn bytes(&self) -> &[u8] {
        // SAFETY: initialized allocation, used checked against its capacity.
        unsafe { slice::from_raw_parts(self.words.as_ptr().cast(), self.used) }
    }
}

fn metadata(mut query: impl FnMut(*mut u8, *mut u32) -> u32) -> io::Result<Metadata> {
    let mut size = 0;
    let status = query(ptr::null_mut(), &mut size);
    if status != ERROR_INSUFFICIENT_BUFFER {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let capacity = size as usize;
    if capacity == 0 || capacity > MAX_METADATA {
        return Err(io::Error::other("invalid manifest metadata size"));
    }
    let mut words = vec![0u64; capacity.div_ceil(size_of::<u64>())];
    let status = query(words.as_mut_ptr().cast(), &mut size);
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let used = size as usize;
    if used == 0 || used > capacity {
        return Err(io::Error::other("invalid returned manifest metadata size"));
    }
    Ok(Metadata { words, used })
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn descriptor(bytes: &[u8], offset: usize) -> Option<EVENT_DESCRIPTOR> {
    let value = bytes.get(offset..offset.checked_add(size_of::<EVENT_DESCRIPTOR>())?)?;
    // SAFETY: exact checked initialized range; descriptor contains integers.
    Some(unsafe { ptr::read_unaligned(value.as_ptr().cast()) })
}

fn task_matches(bytes: &[u8], offset: usize, expected: &str) -> bool {
    if offset < offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray) || !offset.is_multiple_of(2) {
        return false;
    }
    let Some(value) = bytes.get(offset..) else {
        return false;
    };
    let mut units = value
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_ne_bytes(*pair));
    expected
        .encode_utf16()
        .all(|unit| units.next() == Some(unit))
        && units.next() == Some(0)
}

pub(crate) fn same_event(left: &EVENT_DESCRIPTOR, right: &EVENT_DESCRIPTOR) -> bool {
    left.Id == right.Id
        && left.Version == right.Version
        && left.Opcode == right.Opcode
        && left.Task == right.Task
        && left.Channel == right.Channel
}

pub(crate) struct Scope<const N: usize = 2> {
    pub(crate) descriptors: [EVENT_DESCRIPTOR; N],
    keyword: u64,
}

impl<const N: usize> Scope<N> {
    pub(crate) fn keyword(&self) -> u64 {
        self.keyword
    }
}

pub(crate) fn scope() -> io::Result<Scope> {
    checked_scope(IDS, TASKS)
}

pub(crate) fn frame_scope() -> io::Result<Scope> {
    checked_scope(
        [1074, 1075],
        [
            "OutputDuplicationGetFrameInfo",
            "OutputDuplicationReleaseFrame",
        ],
    )
}

#[cfg(test)]
pub(crate) fn combined_scope() -> io::Result<Scope<4>> {
    let lifecycle = scope()?;
    let frame = frame_scope()?;
    Ok(Scope {
        descriptors: [
            lifecycle.descriptors[0],
            lifecycle.descriptors[1],
            frame.descriptors[0],
            frame.descriptors[1],
        ],
        keyword: lifecycle.keyword() | frame.keyword(),
    })
}

fn manifest_list(provider: &mut GUID) -> io::Result<Metadata> {
    metadata(|buffer, size| {
        // SAFETY: live fixed GUID, documented null size query or sized output.
        unsafe { TdhEnumerateManifestProviderEvents(provider, buffer.cast(), size) }
    })
}

fn manifest_descriptors(
    list: &Metadata,
) -> io::Result<impl Iterator<Item = io::Result<EVENT_DESCRIPTOR>> + '_> {
    let bytes = list.bytes();
    let count = read_u32(bytes, offset_of!(PROVIDER_EVENT_INFO, NumberOfEvents))
        .ok_or_else(|| io::Error::other("missing provider descriptor count"))?
        as usize;
    let start = offset_of!(PROVIDER_EVENT_INFO, EventDescriptorsArray);
    if count == 0
        || count > MAX_DESCRIPTORS
        || start + count * size_of::<EVENT_DESCRIPTOR>() > bytes.len()
    {
        return Err(io::Error::other("invalid provider descriptor list"));
    }
    Ok((0..count).map(move |index| {
        descriptor(bytes, start + index * size_of::<EVENT_DESCRIPTOR>())
            .ok_or_else(|| io::Error::other("invalid event descriptor"))
    }))
}

fn registration_pair(
    items: impl IntoIterator<Item = io::Result<EVENT_DESCRIPTOR>>,
) -> io::Result<Scope> {
    let mut selected = [None; 2];
    for item in items {
        let item = item?;
        let Some(slot) = [1000, 1001].iter().position(|id| *id == item.Id) else {
            continue;
        };
        if item.Version != 0
            || item.Opcode != 0
            || item.Level != 4
            || item.Keyword & PROVIDER_KEYWORDS != 0x400
            || selected[slot].replace(item).is_some()
        {
            return Err(io::Error::other(
                "unsupported or ambiguous registration descriptor",
            ));
        }
    }
    let [Some(control), Some(registration)] = selected else {
        return Err(io::Error::other("registration descriptors unavailable"));
    };
    Ok(Scope {
        descriptors: [control, registration],
        keyword: 0x400,
    })
}

const REGISTRATION_FIELDS: [(&str, u16, u16); 4] = [
    ("ReturnValue", TDH_INTYPE_UINT32 as u16, 4),
    ("UsagePage", TDH_INTYPE_UINT16 as u16, 2),
    ("Usage", TDH_INTYPE_UINT16 as u16, 2),
    ("Flags", TDH_INTYPE_UINT32 as u16, 4),
];
const REGISTRATION_PROPERTY_COUNT: usize = 21;

fn registration_scalar_fields(bytes: &[u8]) -> io::Result<()> {
    let start = offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray);
    let stride = size_of::<EVENT_PROPERTY_INFO>();
    let end = start + REGISTRATION_PROPERTY_COUNT * stride;
    let invalid = || io::Error::other("unsupported Win32k registration scalar schema");
    if read_u32(bytes, offset_of!(TRACE_EVENT_INFO, PropertyCount))
        != Some(REGISTRATION_PROPERTY_COUNT as u32)
        || read_u32(bytes, offset_of!(TRACE_EVENT_INFO, TopLevelPropertyCount))
            != Some(REGISTRATION_PROPERTY_COUNT as u32)
    {
        return Err(invalid());
    }
    let properties = bytes.get(start..end).ok_or_else(invalid)?;
    for (index, entry) in properties.chunks_exact(stride).enumerate() {
        // SAFETY: checked initialized fixed-size range; all fields/unions
        // contain integers only. No pointer or event payload access.
        let property: EVENT_PROPERTY_INFO = unsafe { ptr::read_unaligned(entry.as_ptr().cast()) };
        let offset = property.NameOffset as usize;
        if offset < end || !offset.is_multiple_of(2) {
            return Err(invalid());
        }
        let name = bytes.get(offset..).ok_or_else(invalid)?;
        if !name
            .as_chunks::<2>()
            .0
            .iter()
            .take(97)
            .any(|unit| *unit == [0, 0])
        {
            return Err(invalid());
        }
        if let Some((expected, kind, length)) = REGISTRATION_FIELDS.get(index) {
            if property.Flags != 0 || !task_matches(bytes, offset, expected) {
                return Err(invalid());
            }
            // SAFETY: zero flags select the ordinary fixed scalar layout
            // and literal count/length union members.
            let (scalar, count, size) = unsafe {
                (
                    property.Anonymous1.nonStructType,
                    property.Anonymous2.count,
                    property.Anonymous3.length,
                )
            };
            if scalar.InType != *kind || count != 1 || size != *length {
                return Err(invalid());
            }
        } else if REGISTRATION_FIELDS
            .iter()
            .any(|(expected, _, _)| task_matches(bytes, offset, expected))
        {
            return Err(invalid());
        }
    }
    Ok(())
}

pub(crate) fn registration_scope() -> io::Result<Scope> {
    let mut provider = WIN32K;
    let list = manifest_list(&mut provider)?;
    let scope = registration_pair(manifest_descriptors(&list)?)?;
    let item = scope.descriptors[1];
    let info = metadata(|buffer, size| {
        // SAFETY: exact fixed provider and selected v0 descriptor, checked
        // static metadata output only; no trace or event instance.
        unsafe { TdhGetManifestEventInformation(&provider, &item, buffer.cast(), size) }
    })?;
    let bytes = info.bytes();
    if bytes.len() < offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray) {
        return Err(io::Error::other("truncated Win32k registration metadata"));
    }
    // SAFETY: checked fixed header includes the full integer-only GUID.
    let actual_provider: GUID = unsafe {
        ptr::read_unaligned(
            bytes
                .as_ptr()
                .add(offset_of!(TRACE_EVENT_INFO, ProviderGuid))
                .cast(),
        )
    };
    let actual = descriptor(bytes, offset_of!(TRACE_EVENT_INFO, EventDescriptor))
        .ok_or_else(|| io::Error::other("missing Win32k registration descriptor"))?;
    if !same_guid(&actual_provider, &WIN32K)
        || !same_event(&actual, &item)
        || actual.Level != item.Level
        || actual.Keyword != item.Keyword
    {
        return Err(io::Error::other(
            "Win32k registration manifest identity mismatch",
        ));
    }
    registration_scalar_fields(bytes)?;
    Ok(scope)
}

fn checked_scope(ids: [u16; 2], tasks: [&str; 2]) -> io::Result<Scope> {
    let mut provider = DXGKRNL;
    let list = manifest_list(&mut provider)?;
    let provider_ptr = ptr::addr_of_mut!(provider);
    let mut selected = [None; 2];
    for item in manifest_descriptors(&list)? {
        let item = item?;
        if item.Version != 0 {
            continue;
        }
        let Some(slot) = ids.iter().position(|id| *id == item.Id) else {
            continue;
        };
        if selected[slot].replace(item).is_some() {
            return Err(io::Error::other("ambiguous DXGI event descriptor"));
        }
    }
    let [Some(create), Some(destroy)] = selected else {
        return Err(io::Error::other("DXGI v0 manifest unavailable"));
    };
    let descriptors = [create, destroy];
    let mut keyword = 0;
    for (index, item) in descriptors.iter().enumerate() {
        let bits = item.Keyword & PROVIDER_KEYWORDS;
        if item.Opcode != 0 || item.Task == 0 || bits == 0 {
            return Err(io::Error::other("unsupported DXGI descriptor"));
        }
        let mut requested = *item;
        let item_ptr = ptr::addr_of_mut!(requested);
        let info = metadata(|buffer, size| {
            // SAFETY: live fixed GUID and exact descriptor, checked output.
            unsafe { TdhGetManifestEventInformation(provider_ptr, item_ptr, buffer.cast(), size) }
        })?;
        let info_bytes = info.bytes();
        if info_bytes.len() < offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray) {
            return Err(io::Error::other("truncated DXGI event metadata"));
        }
        // SAFETY: checked fixed header includes the full integer-only GUID.
        let actual_provider: GUID = unsafe {
            ptr::read_unaligned(
                info_bytes
                    .as_ptr()
                    .add(offset_of!(TRACE_EVENT_INFO, ProviderGuid))
                    .cast(),
            )
        };
        let actual = descriptor(info_bytes, offset_of!(TRACE_EVENT_INFO, EventDescriptor))
            .ok_or_else(|| io::Error::other("missing DXGI descriptor"))?;
        let task = read_u32(info_bytes, offset_of!(TRACE_EVENT_INFO, TaskNameOffset))
            .ok_or_else(|| io::Error::other("missing DXGI task name"))? as usize;
        if !same_guid(&actual_provider, &DXGKRNL)
            || !same_event(&actual, item)
            || !task_matches(info_bytes, task, tasks[index])
        {
            return Err(io::Error::other("DXGI manifest identity mismatch"));
        }
        keyword |= bits;
    }
    Ok(Scope {
        descriptors,
        keyword,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ControllerIdentity {
    Present,
    Absent,
    Unknown,
}

impl ControllerIdentity {
    fn classify(checks: [Option<bool>; 5]) -> Self {
        if checks.contains(&Some(true)) {
            Self::Present
        } else if checks.contains(&None) {
            Self::Unknown
        } else {
            Self::Absent
        }
    }

    fn read() -> Self {
        Self::classify(
            [
                WinBuiltinAdministratorsSid,
                WinBuiltinPerfLoggingUsersSid,
                WinLocalSystemSid,
                WinLocalServiceSid,
                WinNetworkServiceSid,
            ]
            .map(enabled_identity),
        )
    }

    fn label(self) -> &'static str {
        match self {
            Self::Present => crate::tr!("present", "присутствует"),
            Self::Absent => crate::tr!("absent", "отсутствует"),
            Self::Unknown => crate::tr!("unknown", "неизвестно"),
        }
    }
}

fn enabled_identity(kind: WELL_KNOWN_SID_TYPE) -> Option<bool> {
    let mut sid = [0u32; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<u32>())];
    let mut size = SECURITY_MAX_SID_SIZE;
    // SAFETY: fixed well-known SID, initialized aligned output, no token changes.
    let created =
        unsafe { CreateWellKnownSid(kind, ptr::null_mut(), sid.as_mut_ptr().cast(), &mut size) };
    if created == 0 || size == 0 || size > SECURITY_MAX_SID_SIZE {
        return None;
    }
    let mut enabled = 0;
    // SAFETY: checked SID from successful creation, current effective token only.
    let checked =
        unsafe { CheckTokenMembership(ptr::null_mut(), sid.as_mut_ptr().cast(), &mut enabled) };
    (checked != 0).then_some(enabled != 0)
}

pub(crate) struct Health {
    lifecycle: io::Result<Scope>,
    frame: io::Result<Scope>,
    registration: io::Result<Scope>,
    identity: ControllerIdentity,
}

fn manifest_display(result: &io::Result<Scope>, label: &str) -> String {
    match result {
        Ok(scope) => {
            let count = scope.descriptors.len();
            let keyword = scope.keyword();
            crate::trf!(
                "{label}: available ({count} descriptors; keyword 0x{keyword:016x}).",
                "{label}: доступен ({count} дескриптора; маска 0x{keyword:016x})."
            )
        }
        Err(error) => match error.raw_os_error() {
            Some(code) => crate::trf!(
                "{label}: unavailable (Win32 {code}).",
                "{label}: недоступен (Win32 {code})."
            ),
            None => crate::trf!(
                "{label}: missing, unsupported or invalid.",
                "{label}: отсутствует, не поддерживается или некорректен."
            ),
        },
    }
}

impl Health {
    pub(crate) fn read() -> Self {
        Self {
            lifecycle: scope(),
            frame: frame_scope(),
            registration: registration_scope(),
            identity: ControllerIdentity::read(),
        }
    }

    pub(crate) fn display(&self) -> String {
        let lifecycle = manifest_display(
            &self.lifecycle,
            crate::tr!("DXGI lifecycle manifest", "Манифест жизненного цикла DXGI"),
        );
        let frame = manifest_display(
            &self.frame,
            crate::tr!("DXGI frame manifest", "Манифест кадров DXGI"),
        );
        let registration = manifest_display(
            &self.registration,
            crate::tr!(
                "Win32k registration header and scalar metadata",
                "Манифест заголовков и числовых полей регистрации Win32k"
            ),
        );
        let identity = self.identity.label();
        crate::trf!(
            "{lifecycle}\r\n{frame}\r\n{registration}\r\nETW default controller identity: {identity}. Authorization not tested.\r\nScreen capture methods: DXGI inactive; Windows Graphics Capture and GDI unsupported.\r\nPrivacy event monitoring: inactive. Screen recording and keyboard interception coverage unknown.",
            "{lifecycle}\r\n{frame}\r\n{registration}\r\nСтандартный признак прав контроллера ETW: {identity}. Разрешения не проверены.\r\nМетоды захвата экрана: DXGI не активен; Windows Graphics Capture и GDI не поддерживаются.\r\nМониторинг событий приватности не активен. Покрытие записи экрана и перехвата клавиатуры неизвестно."
        )
    }

    fn complete(&self) -> bool {
        self.lifecycle.is_ok() && self.frame.is_ok() && self.registration.is_ok()
    }
}

pub(crate) fn run() -> io::Result<()> {
    let health = Health::read();
    println!("{}", health.display());
    if !health.complete() {
        return Err(io::Error::other(crate::tr!(
            "Privacy manifest health incomplete",
            "Данные манифестов приватности неполны"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_distinguishes_independent_schema_states() {
        let known = || Scope {
            descriptors: [EVENT_DESCRIPTOR::default(); 2],
            keyword: 1,
        };
        let missing = || io::Error::other("unsupported fixture schema");
        let health = Health {
            lifecycle: Ok(known()),
            frame: Err(io::Error::from_raw_os_error(5)),
            registration: Ok(known()),
            identity: ControllerIdentity::Absent,
        };
        assert!(!health.complete());
        let display = health.display();
        assert!(display.contains("DXGI lifecycle manifest: available"));
        assert!(display.contains("DXGI frame manifest: unavailable (Win32 5)."));
        assert!(display.contains("Privacy event monitoring: inactive."));
        assert!(display.contains("Windows Graphics Capture and GDI unsupported."));
        assert!(
            display.contains("ETW default controller identity: absent. Authorization not tested.")
        );
        let health = Health {
            lifecycle: Err(missing()),
            frame: Ok(known()),
            registration: Err(missing()),
            identity: ControllerIdentity::Unknown,
        };
        assert!(!health.complete());
        let display = health.display();
        assert!(display.contains("DXGI lifecycle manifest: missing, unsupported or invalid."));
        assert!(display.contains("DXGI frame manifest: available"));
        assert!(display.contains("Win32k registration header and scalar metadata: missing"));
        crate::localization::initialize(Some(crate::localization::Language::Russian));
        assert!(health.display().contains("Манифест кадров DXGI: доступен"));
        assert!(
            health
                .display()
                .contains("Манифест заголовков и числовых полей регистрации Win32k: отсутствует")
        );
        assert!(
            health
                .display()
                .contains("Windows Graphics Capture и GDI не поддерживаются.")
        );
        crate::localization::initialize(Some(crate::localization::Language::English));
        assert!(
            Health {
                lifecycle: Ok(known()),
                frame: Ok(known()),
                registration: Ok(known()),
                identity: ControllerIdentity::Present,
            }
            .complete()
        );
    }

    #[test]
    fn registration_requires_unique_supported_descriptors() {
        let control = EVENT_DESCRIPTOR {
            Id: 1000,
            Level: 4,
            Keyword: 0x400,
            ..Default::default()
        };
        let registration = EVENT_DESCRIPTOR {
            Id: 1001,
            ..control
        };
        assert!(registration_pair([Ok(control), Ok(registration)]).is_ok());
        assert!(registration_pair([Ok(control)]).is_err());
        assert!(registration_pair([Ok(control), Ok(control), Ok(registration)]).is_err());
        for invalid in [
            EVENT_DESCRIPTOR {
                Version: 1,
                ..registration
            },
            EVENT_DESCRIPTOR {
                Level: 5,
                ..registration
            },
            EVENT_DESCRIPTOR {
                Opcode: 1,
                ..registration
            },
            EVENT_DESCRIPTOR {
                Keyword: 0x800,
                ..registration
            },
        ] {
            assert!(registration_pair([Ok(control), Ok(invalid)]).is_err());
        }
        assert!(registration_pair([Ok(control), Err(io::Error::other("invalid"))]).is_err());
    }

    #[test]
    fn registration_scalar_schema_rejects_malformed_or_ambiguous_properties() {
        let start = offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray);
        let stride = size_of::<EVENT_PROPERTY_INFO>();
        let end = start + REGISTRATION_PROPERTY_COUNT * stride;
        let mut bytes = vec![0; end];
        for offset in [
            offset_of!(TRACE_EVENT_INFO, PropertyCount),
            offset_of!(TRACE_EVENT_INFO, TopLevelPropertyCount),
        ] {
            bytes[offset..offset + 4]
                .copy_from_slice(&(REGISTRATION_PROPERTY_COUNT as u32).to_ne_bytes());
        }
        for index in 0..REGISTRATION_PROPERTY_COUNT {
            let at = start + index * stride;
            let name_offset = bytes.len() as u32;
            let name_at = at + offset_of!(EVENT_PROPERTY_INFO, NameOffset);
            bytes[name_at..name_at + 4].copy_from_slice(&name_offset.to_ne_bytes());
            let name = if let Some((name, kind, length)) = REGISTRATION_FIELDS.get(index) {
                for (offset, value) in [
                    (offset_of!(EVENT_PROPERTY_INFO, Anonymous1), *kind),
                    (offset_of!(EVENT_PROPERTY_INFO, Anonymous2), 1),
                    (offset_of!(EVENT_PROPERTY_INFO, Anonymous3), *length),
                ] {
                    bytes[at + offset..at + offset + 2].copy_from_slice(&value.to_ne_bytes());
                }
                (*name).to_owned()
            } else {
                format!("Other{index}")
            };
            for unit in name.encode_utf16().chain([0]) {
                bytes.extend_from_slice(&unit.to_ne_bytes());
            }
        }
        assert!(registration_scalar_fields(&bytes).is_ok());
        assert!(registration_scalar_fields(&bytes[..end - 1]).is_err());
        assert!(registration_scalar_fields(&bytes[..bytes.len() - 2]).is_err());
        for offset in [
            offset_of!(EVENT_PROPERTY_INFO, Flags),
            offset_of!(EVENT_PROPERTY_INFO, Anonymous1),
            offset_of!(EVENT_PROPERTY_INFO, Anonymous2),
            offset_of!(EVENT_PROPERTY_INFO, Anonymous3),
            offset_of!(EVENT_PROPERTY_INFO, NameOffset),
        ] {
            let mut invalid = bytes.clone();
            invalid[start + offset] ^= 1;
            assert!(registration_scalar_fields(&invalid).is_err());
        }
        let name_at = offset_of!(EVENT_PROPERTY_INFO, NameOffset);
        let mut duplicate = bytes.clone();
        let first = read_u32(&bytes, start + name_at).unwrap();
        let other = start + 4 * stride + name_at;
        duplicate[other..other + 4].copy_from_slice(&first.to_ne_bytes());
        assert!(registration_scalar_fields(&duplicate).is_err());
        let mut wrong_count = bytes;
        let count = offset_of!(TRACE_EVENT_INFO, TopLevelPropertyCount);
        wrong_count[count..count + 4].copy_from_slice(&20u32.to_ne_bytes());
        assert!(registration_scalar_fields(&wrong_count).is_err());
    }

    #[test]
    fn controller_identity_is_not_authorization() {
        assert_eq!(
            ControllerIdentity::classify([Some(false); 5]),
            ControllerIdentity::Absent
        );
        assert_eq!(
            ControllerIdentity::classify([None; 5]),
            ControllerIdentity::Unknown
        );
        for index in 0..5 {
            let mut checks = [Some(false); 5];
            checks[index] = None;
            assert_eq!(
                ControllerIdentity::classify(checks),
                ControllerIdentity::Unknown
            );
            checks[index] = Some(true);
            assert_eq!(
                ControllerIdentity::classify(checks),
                ControllerIdentity::Present
            );
        }
        assert_eq!(
            ControllerIdentity::classify([None, Some(true), None, None, None]),
            ControllerIdentity::Present
        );
    }

    #[test]
    fn manifest_name_requires_exact_bounded_terminator() {
        let offset = offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray);
        let mut bytes = vec![0; offset];
        for unit in "OutputDuplicationCreate".encode_utf16().chain([0]) {
            bytes.extend_from_slice(&unit.to_ne_bytes());
        }
        assert!(task_matches(&bytes, offset, TASKS[0]));
        assert!(!task_matches(&bytes, offset, TASKS[1]));
        assert!(!task_matches(&bytes, offset + 1, TASKS[0]));
        assert!(!task_matches(&bytes[..bytes.len() - 2], offset, TASKS[0]));
        assert!(!task_matches(&bytes, 0, TASKS[0]));
        assert!(descriptor(&[], 0).is_none());
        assert!(descriptor(&bytes, usize::MAX).is_none());
    }
}
