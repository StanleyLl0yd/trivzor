# Roadmap

All milestones require code, applicable tests, documented limitations and coherent PR integration. Unverified functionality is not release-ready. Existing GitHub M0–M6 milestones are the planning authority; reconcile actual IDs when available.

| Milestone | Entry | Deliverables and exit evidence |
|---|---|---|
| M0 Technical Discovery | Initialized repo | Rust workspace, CI, threat model, native UI prototype, remote auth/SMB/RDP discovery and early screen/input/Remote Registry/remote Event Log experiments; first vertical slice; capability matrix with actual observations or explicit blockers. |
| M1 v0.1.0 Technical Preview | M0 core feasibility understood | Native service/tray/UI, auth/SMB/RDP, first verified privacy sensors, history, notifications, health and install/cleanup. Demonstrable Windows preview. |
| M2 v0.2.0 Privacy Monitor | M1 verified | Expanded capture/input, camera/mic where supported, remote admin, coverage/health, positive and negative Windows tests and explicit gaps. |
| M3 v0.3.0 Context-Aware | M2 verified | Sessions, incident timeline, application history, trust, baseline, adaptive profiles; attribution and notification quality tests. |
| M4 v0.4.0 Monitor & Control | M3 verified | Authorized IPC, manual/policy response, revalidation, reversible operations, audit, failure/race/security tests. |
| M5 v0.5.0 Beta | M4 verified | Dual Mode, managed config, optional notifications/export, coverage, native UI, RU/EN, accessibility, install/upgrade/uninstall tests. |
| M6 v1.0.0 Production | M5 verified | Full repository-wide code/security/unsafe/dependency/supply-chain audit, actual Windows 10/11 testing, defined performance and soak/recovery tests, coverage evidence, verified release artifacts and docs. |

M0 current: bounded native Security snapshot/push subscription, local controlled 4625 and recovery, passive monitoring-health records, four audit prerequisites and visible WTS sampling integrated with hosted Windows evidence. Generic 4778/4779 schemas verified; positive reconnect/disconnect delivery and remote origin remain open. Session refresh and verified portable CI packaging are the immediate product slice. Same-host RPC and DXGI lifecycle experiments provide method-specific evidence only; promote shared privacy sensor code through a separate hosted CI fixture until ETW ownership/cleanup permits safe distribution. Keyboard interception remains an explicit unsupported/unknown coverage gap pending a safe observation method. First portable client launched as both ordinary user and administrator; significant startup Security decoding gap (58/128 rejected), no positive live client delivery. Second client sample localizes 65/128 rejects to 4719 v1. Immediate M0 priority: narrow schema compatibility fix, native icon integration and client retest of the console-free package; then native installed-mode service/tray/UI, first verified privacy sensor, history and notifications. Do not claim milestone acceptance based on a test ZIP or indefinitely delay useful product slices.

Release progression as above; patch versions as justified. Windows x64 portable ZIP plus appropriate native installer, checksums, release notes and accurate signing/preview status. No kernel driver required. Publish only after authorized criteria met.
