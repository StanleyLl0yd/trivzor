#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(all(windows, feature = "gui-subsystem"), windows_subsystem = "windows")]

#[cfg(windows)]
mod consent;
#[cfg(windows)]
mod dpi;
#[cfg(windows)]
mod dxgi_manifest;
#[cfg(all(windows, test))]
mod dxgi_probe;
#[cfg(all(windows, any(test, feature = "ci-privacy-probe")))]
mod dxgi_sensor;
#[cfg(all(
    windows,
    any(test, feature = "ci-privacy-probe", feature = "ci-service-fixture")
))]
mod etw_probe;
#[cfg(windows)]
mod health;
#[cfg(windows)]
mod inventory;
#[cfg(all(windows, test))]
mod keyboard_probe;
mod localization;
#[cfg(windows)]
mod preferences;
#[cfg(all(windows, test))]
mod rpc_probe;
#[cfg(all(windows, feature = "ci-service-fixture"))]
mod service;
#[cfg(windows)]
mod sessions;
#[cfg(windows)]
mod smb_sessions;
#[cfg(windows)]
mod snapshot;
#[cfg(windows)]
mod source_health;
#[cfg(windows)]
mod subscription;
#[cfg(windows)]
mod terminal_history;
#[cfg(windows)]
mod terminal_live;
#[cfg(windows)]
mod ui;

#[cfg(all(windows, feature = "gui-subsystem"))]
fn show_gui_error(message: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
    let text = snapshot::wide(message);
    let title = snapshot::wide("Trivzor");
    // SAFETY: NUL-terminated buffers live for this synchronous modal dialog.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        )
    };
}

fn main() -> std::process::ExitCode {
    let mut args: Vec<_> = std::env::args().skip(1).collect();
    // Explicit launch override takes precedence over saved presentation language.
    let language = match args.first().map(String::as_str) {
        Some("--lang=en") => Some(Some(localization::Language::English)),
        Some("--lang=ru") => Some(Some(localization::Language::Russian)),
        Some("--lang=system") => Some(None),
        _ => None,
    };
    if language.is_some() {
        args.remove(0);
    }
    #[cfg(windows)]
    let language = language.unwrap_or_else(|| {
        preferences::read(preferences::Setting::Language)
            .unwrap_or_default()
            .language()
    });
    #[cfg(not(windows))]
    let language = language.flatten();
    localization::initialize(language);
    #[cfg(all(windows, feature = "gui-subsystem"))]
    if !(args.is_empty() || args == ["ui"]) {
        show_gui_error(crate::tr!(
            "Use trivzor-cli.exe for command-line diagnostics.",
            "Для диагностики из командной строки используйте trivzor-cli.exe."
        ));
        return std::process::ExitCode::FAILURE;
    }
    if args == ["--version"] {
        println!("Trivzor {}", env!("CARGO_PKG_VERSION"));
        return std::process::ExitCode::SUCCESS;
    }
    #[cfg(all(windows, feature = "ci-service-fixture"))]
    if args == ["service", "--ci-fixture"]
        || args == ["service", "--ci-ownership"]
        || args == ["service", "--ci-etw"]
    {
        return match service::run(args[1] == "--ci-ownership", args[1] == "--ci-etw") {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Service fixture incomplete: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    let desktop = args.is_empty() || args == ["ui"];
    let health = args == ["health"];
    let admin_health = args == ["admin-health"];
    let privacy_health = args == ["privacy-health"];
    let consent = args == ["consent-health"];
    let inventory = args == ["remote-inventory"];
    let sessions = args == ["sessions"];
    let smb_sessions = args == ["smb-sessions"];
    let terminal_history = args == ["sessions-history"];
    let admin_history = args == ["admin-history"];
    let snapshot = args == ["snapshot"] || args == ["snapshot", "--counts-only"];
    #[cfg(all(windows, feature = "ci-privacy-probe"))]
    if args.first().is_some_and(|arg| arg == "privacy") {
        let seconds = if args.len() == 3 && args[1] == "--experimental" {
            args[2].parse::<u64>().ok().filter(|s| (1..=15).contains(s))
        } else {
            None
        };
        return match seconds.map(dxgi_sensor::run) {
            Some(Ok(())) => std::process::ExitCode::SUCCESS,
            Some(Err(error)) => {
                eprintln!("Experimental fixture incomplete: {error}");
                std::process::ExitCode::FAILURE
            }
            None => {
                eprintln!("CI fixture only: privacy --experimental <1-15 seconds>");
                std::process::ExitCode::FAILURE
            }
        };
    }
    let terminal_seconds =
        if args.first().is_some_and(|arg| arg == "sessions-watch") && args.len() == 2 {
            args[1]
                .parse::<u64>()
                .ok()
                .filter(|s| (1..=3600).contains(s))
        } else {
            None
        };
    let admin_seconds = if args.first().is_some_and(|arg| arg == "admin-watch") && args.len() == 2 {
        args[1]
            .parse::<u64>()
            .ok()
            .filter(|s| (1..=3600).contains(s))
    } else {
        None
    };
    let seconds = if args.first().is_some_and(|arg| arg == "watch")
        && (args.len() == 2 || (args.len() == 3 && args[2] == "--counts-only"))
    {
        args[1]
            .parse::<u64>()
            .ok()
            .filter(|s| (1..=3600).contains(s))
    } else {
        None
    };
    if !desktop
        && !snapshot
        && !health
        && !admin_health
        && !privacy_health
        && !consent
        && !inventory
        && !sessions
        && !smb_sessions
        && !terminal_history
        && !admin_history
        && admin_seconds.is_none()
        && terminal_seconds.is_none()
        && seconds.is_none()
    {
        eprintln!(
            "{}",
            crate::tr!(
                "M0: trivzor [--lang=en|ru|system] [ui] | health | admin-health | privacy-health | consent-health | remote-inventory | sessions | smb-sessions | admin-history | admin-watch <1-3600 seconds> | sessions-history | sessions-watch <1-3600 seconds> | snapshot [--counts-only] | watch <1-3600 seconds> [--counts-only]",
                "M0: trivzor [--lang=en|ru|system] [ui] | health | admin-health | privacy-health | consent-health | remote-inventory | sessions | smb-sessions | admin-history | admin-watch <1–3600 секунд> | sessions-history | sessions-watch <1–3600 секунд> | snapshot [--counts-only] | watch <1–3600 секунд> [--counts-only]"
            )
        );
        return std::process::ExitCode::FAILURE;
    }
    #[cfg(windows)]
    {
        let quiet = args.last().is_some_and(|arg| arg == "--counts-only");
        let result = if desktop {
            ui::run()
        } else if health {
            health::run()
        } else if admin_health {
            source_health::run_admin()
        } else if privacy_health {
            dxgi_manifest::run()
        } else if consent {
            consent::run()
        } else if inventory {
            inventory::run()
        } else if sessions {
            sessions::run()
        } else if smb_sessions {
            smb_sessions::run()
        } else if terminal_history {
            terminal_history::run()
        } else if admin_history {
            terminal_history::run_admin()
        } else if let Some(seconds) = admin_seconds {
            terminal_live::run_admin(seconds)
        } else if let Some(seconds) = terminal_seconds {
            terminal_live::run(seconds)
        } else if let Some(seconds) = seconds {
            subscription::run(seconds, quiet)
        } else {
            snapshot::run(quiet)
        };
        match result {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                #[cfg(feature = "gui-subsystem")]
                show_gui_error(&crate::trf!(
                    "Coverage unavailable/incomplete: {}",
                    "Покрытие недоступно или неполное: {}",
                    error
                ));
                #[cfg(not(feature = "gui-subsystem"))]
                eprintln!(
                    "{}",
                    crate::trf!(
                        "Coverage unavailable/incomplete: {}",
                        "Покрытие недоступно или неполное: {}",
                        error
                    )
                );
                std::process::ExitCode::FAILURE
            }
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!(
            "{}",
            crate::tr!(
                "Windows Security telemetry unavailable on this platform",
                "Телеметрия Windows Security недоступна на этой платформе"
            )
        );
        std::process::ExitCode::FAILURE
    }
}
