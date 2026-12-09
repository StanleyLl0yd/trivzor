#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(all(windows, test))]
mod dxgi_probe;
#[cfg(all(windows, any(test, feature = "ci-privacy-probe")))]
mod dxgi_sensor;
#[cfg(all(windows, any(test, feature = "ci-privacy-probe")))]
mod etw_probe;
#[cfg(windows)]
mod health;
#[cfg(all(windows, test))]
mod rpc_probe;
#[cfg(windows)]
mod sessions;
#[cfg(windows)]
mod snapshot;
#[cfg(windows)]
mod subscription;
#[cfg(windows)]
mod ui;

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--version"] {
        println!("Trivzor {}", env!("CARGO_PKG_VERSION"));
        return std::process::ExitCode::SUCCESS;
    }
    let desktop = args.is_empty() || args == ["ui"];
    let health = args == ["health"];
    let sessions = args == ["sessions"];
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
    if !desktop && !snapshot && !health && !sessions && seconds.is_none() {
        eprintln!(
            "M0: trivzor [ui] | health | sessions | snapshot [--counts-only] | watch <1-3600 seconds> [--counts-only]"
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
        } else if sessions {
            sessions::run()
        } else if let Some(seconds) = seconds {
            subscription::run(seconds, quiet)
        } else {
            snapshot::run(quiet)
        };
        match result {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Coverage unavailable/incomplete: {error}");
                std::process::ExitCode::FAILURE
            }
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("Windows Security telemetry unavailable on this platform");
        std::process::ExitCode::FAILURE
    }
}
