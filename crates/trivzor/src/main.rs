#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(windows)]
mod snapshot;

fn main() -> std::process::ExitCode {
    if std::env::args().skip(1).collect::<Vec<_>>() != ["snapshot"] {
        eprintln!("M0 diagnostic only: trivzor snapshot");
        return std::process::ExitCode::FAILURE;
    }
    #[cfg(windows)]
    {
        match snapshot::run() {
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
