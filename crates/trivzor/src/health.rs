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
            Self::Success => crate::tr!(
                "success enabled; failure not enabled",
                "аудит успеха включён; отказов — нет"
            ),
            Self::Failure => crate::tr!(
                "failure enabled; success not enabled",
                "аудит отказов включён; успеха — нет"
            ),
            Self::SuccessAndFailure => crate::tr!(
                "success and failure enabled",
                "аудит успеха и отказов включён"
            ),
            Self::Disabled => crate::tr!("no auditing configured", "аудит не настроен"),
            Self::ZeroFlags => crate::tr!(
                "zero flags; effective policy unknown",
                "нулевые флаги; действующая политика неизвестна"
            ),
            Self::Unknown(_) => crate::tr!("unknown flags", "неизвестные флаги"),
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
    policies: [Result<Policy, Option<i32>>; 4],
    incomplete: bool,
    source: crate::source_health::Snapshot,
    privacy: io::Result<crate::dxgi_manifest::Scope>,
}

impl Snapshot {
    pub(crate) fn display(&self) -> String {
        crate::trf!(
            "System audit policy (startup snapshot):\r\n{}\r\n{}\r\n\r\nEvent source (startup snapshot):\r\n{}\r\nSource state is not event delivery or coverage.\r\n\r\n{}",
            "Системная политика аудита (при запуске):\r\n{}\r\n{}\r\n\r\nИсточник событий (при запуске):\r\n{}\r\nСостояние источника не подтверждает доставку событий или покрытие.\r\n\r\n{}",
            self.lines().join("\r\n"),
            if self.incomplete {
                crate::tr!(
                    "Some policy responses unavailable or unknown.",
                    "Часть данных политики недоступна или неизвестна."
                )
            } else {
                crate::tr!(
                    "Policy response read; effective policy and delivery unknown.",
                    "Политика прочитана; действующая политика и доставка событий неизвестны."
                )
            },
            self.source.lines().join("\r\n"),
            crate::dxgi_manifest::health_display(&self.privacy)
        )
    }
}

impl Snapshot {
    fn lines(&self) -> [String; 4] {
        let russian = [
            "Вход в систему",
            "Другие события входа и выхода",
            "Общий файловый ресурс",
            "Подробный аудит общего ресурса",
        ];
        std::array::from_fn(|index| {
            let name = crate::localization::current().text(SUBCATEGORIES[index].0, russian[index]);
            match self.policies[index] {
                Ok(Policy::Unknown(flags)) => crate::trf!(
                    "{name}: unknown flags ({flags:#010x})",
                    "{name}: неизвестные флаги ({flags:#010x})"
                ),
                Ok(policy) => format!("{name}: {}", policy.label()),
                Err(Some(code)) => crate::trf!(
                    "{name}: unavailable (Win32 {code})",
                    "{name}: недоступно (Win32 {code})"
                ),
                Err(None) => crate::trf!(
                    "{name}: unknown (invalid policy response)",
                    "{name}: неизвестно (некорректный ответ политики)"
                ),
            }
        })
    }
}

pub(crate) fn snapshot() -> Snapshot {
    let policies = SUBCATEGORIES
        .map(|(_, subcategory)| query(&subcategory).map_err(|error| error.raw_os_error()));
    let incomplete = policies
        .iter()
        .any(|result| matches!(result, Err(_) | Ok(Policy::Unknown(_))));
    Snapshot {
        policies,
        incomplete,
        source: crate::source_health::snapshot(),
        privacy: crate::dxgi_manifest::scope(),
    }
}

pub(crate) fn run() -> io::Result<()> {
    println!(
        "{}",
        crate::tr!(
            "M0 system audit policy snapshot; effective per-user policy and event delivery unknown.",
            "M0: снимок системной политики аудита; действующая политика пользователя и доставка событий неизвестны."
        )
    );
    let snapshot = snapshot();
    for line in snapshot.lines().into_iter().chain(snapshot.source.lines()) {
        println!("{line}");
    }
    println!(
        "{}",
        crate::tr!(
            "Policy and source availability are not detection coverage. No settings changed.",
            "Доступность политики и источника не означает подтверждённое покрытие. Настройки не изменены."
        )
    );
    println!(
        "{}",
        crate::dxgi_manifest::health_display(&snapshot.privacy)
    );
    if snapshot.incomplete {
        return Err(io::Error::other(crate::tr!(
            "system audit policy incomplete or unknown",
            "Данные системной политики аудита неполны или неизвестны"
        )));
    }
    if snapshot.source.incomplete() {
        return Err(io::Error::other(crate::tr!(
            "event source state incomplete or unknown",
            "Данные о состоянии источника неполны или неизвестны"
        )));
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
