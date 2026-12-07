# Architecture

Rust stable / MSVC x64, Windows 10/11. Native Win32, windows-rs (windows-sys for narrow FFI), Direct2D/DirectWrite when justified, SQLite, CNG/DPAPI where appropriate. No mandatory web UI or runtime; native controls preferred, no custom UI framework.

Logical flow: sensors → bounded normalization → detection/correlation/behavioral analysis → local history → policy/authorized response/notifications → desktop. Health is a separate signal. Installation and managed configuration are explicit responsibilities. These are not mandatory separate processes or crates. Privileged service isolated from ordinary-user UI; authenticated and authorized local IPC, restrictive ACLs, bounded message sizes, session agents only where required. Response executor revalidates targets and authorization. No action executor in M0.

M0 workspace: portable pure Rust evidence model; Windows-only read-only Security snapshot using EvtQuery/EvtNext/EvtRender and RAII. Bounded query, bounded render, no history or transmission. Snapshot is not continuous coverage. Future-only pull subscription candidate uses an unnamed event signal, same-thread ownership, bounded per-record parsing, signal-gated drain/reset and finite diagnostic lifetime; bookmark/epoch recovery and verified loss reporting remain planned before uninterrupted coverage claims. Preserve process identity with creation time, logon/session IDs, SID, endpoints, object identity, source event identity and timestamps as appropriate. Handle reuse, restarts, reorder, duplicates, missing events and clock changes; PID, IP, name or timing alone do not establish attribution.

Keep pure business logic free of unsafe. Isolate reviewed native FFI and resource ownership; deny unsafe_op_in_unsafe_fn. Add crates only for real ownership, isolation or reuse needs. Treat all input as untrusted; bounded queues, backpressure, fallible operations and visible failures. Use least privilege; no unrestricted access to history or privileged IPC.

Performance targets, not claims: idle CPU <0.1% where feasible, typical average <1%, service/UI each ~30 MiB or less, notification processing ~1 s after telemetry availability, minimal startup/battery/foreground impact, bounded bursts. Define workload, hardware, memory metric and percentiles before measurement. Prefer event-driven work over polling and measure before optimizing.

Snapshot diagnostic reports rejected records and fails explicitly when partial; counts-only mode avoids individual event records in CI. A native query smoke is not positive remote-action or privacy-sensor evidence.
