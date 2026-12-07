# Repository agent rules

Trivzor is an independent Rust-native Windows 10/11 x64 Personal Security & Privacy Monitor.

**Product-First, Detection-Driven, Evidence-Based, Security-by-Design, Autonomous, Release-Oriented.**

Prioritize correct evidence and explicit coverage, security/privacy/system integrity, working user-visible monitoring and controls, reliability, accessibility and measured efficiency. Build coherent vertical slices early. Investigate difficult P0 sensors in M0 in parallel with feasible functionality. No endless research, speculative abstractions, micro-PRs, redundant checks or documentation for its own sake.

At session start reconcile [checkpoint #2](https://github.com/StanleyLl0yd/trivzor/issues/2) with actual protected main, branches, PRs, CI and release status. Do not assume continuity of local checkouts, previous chats, Windows/macOS hosts or installed tools. Preserve completed work. Update the single checkpoint at meaningful boundaries. Follow ROADMAP.md and the applicable PRODUCT.md, ARCHITECTURE.md, SECURITY.md, THREAT_MODEL.md, PRIVACY.md, DETECTION_MATRIX.md, BRAND.md and DESIGN.md. CONTRIBUTING.md defines build and engineering workflow; DEPENDENCIES.md, TESTING.md and RELEASING.md define their respective gates.

Rust 2024, stable toolchain, x86_64-pc-windows-msvc production target. Forbid unsafe in core; isolate necessary native FFI, deny unsafe_op_in_unsafe_fn, document safety conditions, ownership and errors. Keep platform handles out of business logic. Maintain reviewed toolchain and Cargo.lock; locked builds and strict Clippy after bootstrap. Use Linux/macOS only for appropriate portable code checks. Do not copy browser code or dependencies from Rarog/Zorya.

Use topic branches and protected-main PRs; no bypass, fabricated approvals, checks or signing. Distinguish synthetic, compile, native runtime and end-to-end evidence. Full audits/refactors cover the entire repository unless explicitly narrowed by the owner. Never capture private contents, evade security products, bypass Windows protections, introduce stealth, unauthorized persistence or anti-uninstall. Treat telemetry, IPC and configuration as untrusted.

Continue independent useful work when blocked. No routine owner approval; escalate only genuine permission/credential/runtime blockers, irreversible licensing/administrative decisions, financial commitments or materially new scope. Preserve privacy-preserving authorized GitHub attribution: `Stanley Lloyd` is the owner-approved public pseudonym, `StanleyLl0yd` is the GitHub account handle, and GitHub-provided noreply email addresses are allowed for commits. GitHub's normal squash-merge attribution and signing are allowed; verify actual signatures rather than assuming them. Never publish the owner's real identity, workplace, personal or work email, or private fixtures. No release without actual milestone evidence. Do not sacrifice required detection coverage or security for performance.

Measure progress in supported user scenarios and verified capability, not numbers of crates, PRs, tests or documents.
