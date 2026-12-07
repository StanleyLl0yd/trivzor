# Development and build

Read AGENTS.md and relevant contracts. Use English source identifiers and technical commit messages; README is Russian. Work on topic branches and coherent PRs. Record what works, affected trust boundaries, actual checks and limitations. Do not commit credentials, private logs, real identities, production databases or raw EVTX exports.

## Build environment

Windows 10/11 x64 is the supported product target. Use stable Rust, Cargo, MSVC build tools and Windows SDK; target x86_64-pc-windows-msvc. macOS/Linux may develop and test the portable core, not prove Windows runtime behavior.

Bootstrap on a trusted Windows build host:

    rustup toolchain install stable --profile minimal --component rustfmt --component clippy
    rustup target add x86_64-pc-windows-msvc --toolchain stable
    cargo +stable generate-lockfile

Review and commit the resolved lockfile; record rustc -Vv and cargo -V, establish a reviewed stable toolchain configuration. Do not regenerate unchanged dependencies.

Normal checks after bootstrap:

    cargo fmt --all -- --check
    cargo check --locked --workspace --all-targets
    cargo clippy --locked --workspace --all-targets -- -D warnings
    cargo test --locked --workspace
    cargo build --locked -p trivzor --target x86_64-pc-windows-msvc

Portable core: cargo test --locked -p trivzor-core.

M0 diagnostic: cargo run --locked -p trivzor -- snapshot (after lockfile baseline; authorized Windows machine only). Security log may require elevated rights; do not automatically elevate or change auditing. Snapshot is not continuous monitoring and empty output does not imply safety.

The initial lockfile and stable toolchain configuration must pass actual locked CI; the compiler version is recorded by CI. Fix failures, do not disable gates. Use relevant Windows-native tests, dependency/security checks and TESTING.md for evidence. Keep workflow permissions minimal, actions immutably pinned and checkout credentials nonpersistent. Required checks are configured only after stable successful names exist. Verify exact main after merge where appropriate.

## Full audit or refactor

Cover every repository path and subsystem, including source, tests, configuration, CI, dependencies, assets, packaging, security and documentation. Record baseline and actual coverage. Inspect ownership, stable identities, lifecycle, error paths, resource bounds, unsafe/FFI, trust boundaries, authorization, privacy, supply chain, rulesets and release integrity. Fix real defects without unrelated rewrites. Preserve meaningful regression tests and conservative recovery paths. Track unreviewed areas and findings until resolved; finish with repository-wide verification. See TESTING.md for native evidence. Diff-only reviews are insufficient for a full audit.

Keep one checkpoint (#2); avoid duplicating progress in durable architecture documents.
