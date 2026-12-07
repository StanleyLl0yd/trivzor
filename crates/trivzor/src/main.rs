#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(windows)]
mod snapshot;

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--version"] {
        println!("Trivzor {}", env!("CARGO_PKG_VERSION"));
        return std::process::ExitCode::SUCCESS;
    }
    if args != ["snapshot"] && args != ["snapshot", "--counts-only"] {
        eprintln!("M0 diagnostic only: trivzor snapshot [--counts-only]");
        return std::process::ExitCode::FAILURE;
    }
    #[cfg(windows)]
    {
        match snapshot::run(args.len() == 2) {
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
