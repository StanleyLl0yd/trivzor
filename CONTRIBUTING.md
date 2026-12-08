# Development and build

Read AGENTS.md and relevant contracts. Use English source identifiers and technical commit messages; README.md is the default English product introduction and README.ru.md is the independently authored Russian version. Keep factual scope, stage and limitations aligned; preserve idiomatic language, reciprocal links and the corresponding localized README banner. Work on topic branches and coherent PRs. Record what works, affected trust boundaries, actual checks and limitations. Do not commit credentials, private logs, real identities, production databases or raw EVTX exports.

## Build environment

Windows 10/11 x64 is the supported product target. Use the exact stable Rust release pinned in `rust-toolchain.toml`, Cargo, MSVC build tools and Windows SDK; target x86_64-pc-windows-msvc. macOS/Linux may develop and test the portable core, not prove Windows runtime behavior.

Bootstrap on a trusted Windows build host:

    rustup show
    rustc -Vv
    rustup target add x86_64-pc-windows-msvc
    cargo generate-lockfile

Review and commit the resolved lockfile; record rustc -Vv and cargo -V, update the pinned toolchain only via a reviewed PR with complete CI. Do not regenerate unchanged dependencies.

Normal checks before committing changes:

    cargo fmt --all
    cargo fmt --all -- --check
    cargo check --locked --workspace --all-targets
    cargo clippy --locked --workspace --all-targets -- -D warnings
    cargo test --locked --workspace
    cargo build --locked -p trivzor --target x86_64-pc-windows-msvc

Portable core: cargo test --locked -p trivzor-core.

M0 diagnostic: cargo run --locked -p trivzor -- snapshot (after lockfile baseline; authorized Windows machine only). Security log may require elevated rights; do not automatically elevate or change auditing. Snapshot is not continuous monitoring and empty output does not imply safety.

The lockfile and pinned toolchain configuration must pass actual locked CI; the compiler version is recorded by CI. Fix failures, do not disable gates. Use relevant Windows-native tests, dependency/security checks and TESTING.md for evidence. Keep workflow permissions minimal, actions immutably pinned and checkout credentials nonpersistent. Required checks are configured only after stable successful names exist. Verify exact main after merge where appropriate.

## Connector-only formatting

The strict Windows CI format gate is never waived. On failure it also runs the pinned rustfmt in a disposable checkout, verifies the formatted result, and publishes the exact patch in the job log and `rustfmt-patch` artifact (seven-day retention). The original CI remains failed.

For proactive formatting without a local Rust installation, use the **Format Rust branch** manual workflow from protected main, passing the existing topic branch name and exact 40-character HEAD SHA. It verifies the branch tip and formats an isolated checkout of that revision using main's pinned toolchain. It has read-only repository permissions, no secrets, no push capability, and only publishes a patch. A moving branch requires a new run; a tag or main is not a valid target.

From a trusted terminal, for example:

    gh workflow run format.yml --ref main -f branch=m0/example -f expected_sha=EXACT_HEAD_SHA
    gh run download RUN_ID -n rustfmt-patch -D /tmp/trivzor-rustfmt

Apply only to a clean checkout of the recorded topic SHA with `git apply --check` then `git apply`, review the diff, and commit normally. With the GitHub connector, retrieve the patch from the job log and apply its exact changes to the matching branch using a non-force, expected-HEAD update. A pull-request run may check out a GitHub-generated merge commit instead of the branch SHA. Verify its parent includes the expected HEAD and its entire tree is identical to that HEAD before applying its patch; otherwise reconcile or use the manual exact-branch formatter. Validate every original blob, hunk context and resulting blob identity against the formatter's patch. The first actual failure-path artifact upload and exact application were verified in PR #14 (CI 48036838285). Normal pushes trigger CI; the workflow never pushes with GITHUB_TOKEN (which would suppress the usual push-triggered workflow). If the connector cannot dispatch a workflow, use the failure patch from ordinary CI or the above manual dispatch via GitHub/gh. A patch is not a passing CI result.

## Full audit or refactor

Cover every repository path and subsystem, including source, tests, configuration, CI, dependencies, assets, packaging, security and documentation. Record baseline and actual coverage. Inspect ownership, stable identities, lifecycle, error paths, resource bounds, unsafe/FFI, trust boundaries, authorization, privacy, supply chain, rulesets and release integrity. Fix real defects without unrelated rewrites. Preserve meaningful regression tests and conservative recovery paths. Track unreviewed areas and findings until resolved; finish with repository-wide verification. See TESTING.md for native evidence. Diff-only reviews are insufficient for a full audit.

Keep one checkpoint (#2); avoid duplicating progress in durable architecture documents.
