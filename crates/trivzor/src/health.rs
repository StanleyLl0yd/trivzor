use std::{io, ptr};
use windows_sys::Win32::Security::Authentication::Identity::{
    AUDIT_POLICY_INFORMATION, AuditFree, AuditQuerySystemPolicy,
};
use windows_sys::core::GUID;

// MS-GPAC 2.2.1.2: stable, locale-independent audit subcategory GUIDs.
const SUBCATEGORIES: [(&str, GUID); 4] = [
    (
        "Logon",
        GUID::from_u128(0x0cce9215_69ae_11d9_bed3_505054503030),
    ),
    (
        "Other Logon/Logoff Events",
        GUID::from_u128(0x0cce921c_69ae_11d9_bed3_505054503030),
    ),
    (
        "File Share",
        GUID::from_u128(0x0cce9224_69ae_11d9_bed3_505054503030),
    ),
    (
        "Detailed File Share",
        GUID::from_u128(0x0cce9244_69ae_11d9_bed3_505054503030),
    ),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Policy {
    Success,
    Failure,
    SuccessAndFailure,
    Disabled,
    ZeroFlags,
    Unknown(u32),
}

impl Policy {
    fn from_flags(flags: u32) -> Self {
        // AUDIT_POLICY_INFORMATION: do not infer a known disabled policy
        // from UNCHANGED (0), conflicting or undocumented values.
        match flags {
            1 => Self::Success,
            2 => Self::Failure,
            3 => Self::SuccessAndFailure,
            4 => Self::Disabled,
            0 => Self::ZeroFlags,
            _ => Self::Unknown(flags),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Success => "success enabled; failure not enabled",
            Self::Failure => "failure enabled; success not enabled",
            Self::SuccessAndFailure => "success and failure enabled",
            Self::Disabled => "no auditing configured",
            Self::ZeroFlags => "zero flags; effective policy unknown",
            Self::Unknown(_) => "unknown flags",
        }
    }
}

struct PolicyBuffer(*mut AUDIT_POLICY_INFORMATION);

impl Drop for PolicyBuffer {
    fn drop(&mut self) {
        // SAFETY: non-null buffer owned from a successful AuditQuerySystemPolicy.
        unsafe { AuditFree(self.0.cast()) };
    }
}

fn same_guid(left: &GUID, right: &GUID) -> bool {
    left.data1 == right.data1
        && left.data2 == right.data2
        && left.data3 == right.data3
        && left.data4 == right.data4
}

fn query(subcategory: &GUID) -> io::Result<Policy> {
    let mut raw = ptr::null_mut();
    // SAFETY: one initialized GUID and writable output pointer; success
    // returns one policy entry in an owned buffer. No policy modification.
    let ok = unsafe { AuditQuerySystemPolicy(subcategory, 1, &mut raw) };
    if !ok {
        return Err(io::Error::last_os_error());
    }
    if raw.is_null() {
        return Err(io::Error::other("missing audit policy buffer"));
    }
    let buffer = PolicyBuffer(raw);
    // SAFETY: successful query for exactly one entry; buffer remains owned.
    let policy = unsafe { &*buffer.0 };
    if !same_guid(&policy.AuditSubCategoryGuid, subcategory) {
        return Err(io::Error::other("unexpected audit subcategory"));
    }
    Ok(Policy::from_flags(policy.AuditingInformation))
}

pub(crate) struct Snapshot {
    lines: [String; 4],
    incomplete: bool,
}

impl Snapshot {
    pub(crate) fn display(&self) -> String {
        format!(
            "System audit policy (startup snapshot):\r\n{}\r\n{}",
            self.lines.join("\r\n"),
            if self.incomplete {
                "Some policy responses unavailable or unknown."
            } else {
                "Policy response read; effective policy and delivery unknown."
            }
        )
    }
}

pub(crate) fn snapshot() -> Snapshot {
    let mut incomplete = false;
    let lines = SUBCATEGORIES.map(|(name, subcategory)| match query(&subcategory) {
        Ok(Policy::Unknown(flags)) => {
            incomplete = true;
            format!("{name}: unknown flags ({flags:#010x})")
        }
        Ok(policy) => format!("{name}: {}", policy.label()),
        Err(error) => {
            incomplete = true;
            match error.raw_os_error() {
                Some(code) => format!("{name}: unavailable (Win32 {code})"),
                None => format!("{name}: unknown (invalid policy response)"),
            }
        }
    });
    Snapshot { lines, incomplete }
}

pub(crate) fn run() -> io::Result<()> {
    println!(
        "M0 system audit policy snapshot; effective per-user policy and event delivery unknown."
    );
    let snapshot = snapshot();
    for line in &snapshot.lines {
        println!("{line}");
    }
    println!("Policy availability is not detection coverage. No settings changed.");
    if snapshot.incomplete {
        return Err(io::Error::other(
            "system audit policy incomplete or unknown",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_flags_are_conservative() {
        assert_eq!(Policy::from_flags(1), Policy::Success);
        assert_eq!(Policy::from_flags(2), Policy::Failure);
        assert_eq!(Policy::from_flags(3), Policy::SuccessAndFailure);
        assert_eq!(Policy::from_flags(4), Policy::Disabled);
        assert_eq!(Policy::from_flags(0), Policy::ZeroFlags);
        for flags in [5, 6, 7, 8, u32::MAX] {
            assert_eq!(Policy::from_flags(flags), Policy::Unknown(flags));
        }
    }

    #[test]
    fn subcategory_identity_is_exact() {
        for (index, (_, left)) in SUBCATEGORIES.iter().enumerate() {
            for (other, (_, right)) in SUBCATEGORIES.iter().enumerate() {
                assert_eq!(same_guid(left, right), index == other);
            }
        }
    }
}
