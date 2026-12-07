# Architecture

Rust stable / MSVC x64, Windows 10/11. Native Win32, windows-rs (windows-sys for narrow FFI), Direct2D/DirectWrite when justified, SQLite, CNG/DPAPI where appropriate. No mandatory web UI or runtime.

Logical flow: sensors → bounded normalization → detection/correlation → local history → policy/notifications → desktop. Health is a separate signal. Privileged service isolated from ordinary-user UI; authenticated and authorized local IPC, restrictive ACLs, bounded message sizes, session agents only where required. Response executor revalidates targets and authorization. No action executor in M0.

M0 workspace: pure Rust evidence model; Windows-only read-only Security snapshot using EvtQuery/EvtNext/EvtRender and RAII. Bounded query, bounded render, no history or transmission. Snapshot is not continuous coverage. Planned event-driven subscriptions, bookmarks, channel epochs and explicit loss reporting before continuous monitor claims. Preserve process creation time/session/logon/source identifiers; handle reuse, restarts, reorder, duplicates and clock changes.

Performance targets, not claims: idle CPU <0.1% where feasible, typical average <1%, service/UI each ~30 MiB or less, notification processing ~1 s after telemetry availability. Define workload, hardware, memory metric and percentiles before measurement. Bounded event queues, backpressure and visible failures.
