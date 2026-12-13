# Roadmap

Product-Maturity-First, Portable-First, Evidence-Based, Security-by-Design, Release-Oriented. Keep the approved full product scope; change the order of delivery, not the evidence or security standards.

| State | Scope | Acceptance |
|---|---|---|
| Done (hosted evidence) | Native portable UI/tray, RU/EN, Security snapshot/live and health, WTS/SMB samples, Terminal Services/WinRM/WMI metadata, packaging and eleven diagnostic probes | Recorded in TESTING.md, DETECTION_MATRIX.md and checkpoint #2; physical client coverage is narrower |
| Done (hosted reader evidence; client acceptance open) | Camera/microphone via current-user ConsentStore | Bounded read-only native reader, UI refresh, validated timestamp pairs, missing/partial/unknown states, no contents or paths; controlled positive and negative client evidence before claiming coverage |
| Done (hosted evidence; signer and client acceptance open) | Remote access inventory | IPv4/IPv6 TCP listeners and fixed service/process inventory; signer status only with verified local evidence; distinguish running, listening, installed, unknown and actual sessions |
| Done (hosted evidence; physical visual acceptance open) | Unified security overview | WTS and SMB separately, privacy usage records, remote-access prerequisites and explicit screen/keyboard gaps; useful as ordinary user |
| In progress — M0 | Local publisher-status evidence | Non-Intrusive Verification + Handle-Based Acquisition + Fail-Closed Attribution + Bounded Resource Usage; hosted acquisition controls passed; independent handle-only digest binding passed on hosted fixtures; in-memory signer-policy experiment pending, production publisher verification inactive until verified. No running-image identity or vendor matching claim |
| Next — M1 v0.1.0 Technical Preview | Public portable ZIP, checksums, provenance, bilingual instructions, release notes | Exact protected-main CI, applicable security review, verified package and publisher-status work; explicitly unsigned if no Authenticode certificate, no installer required. State unverified client coverage and pending physical acceptance. |
| After publication — M1 client acceptance | Physical and visual Windows client acceptance on the published v0.1.0 build; authentic screenshots/demo where available | Record exact release identity and controlled positive/negative outcomes; remediate findings, without retroactive or unsupported acceptance claims |
| Later — M2 v0.2.0 Privacy Monitor | Expand verified method-specific remote/privacy coverage including screen/input if feasible; revisit installed mode and ETW only after feedback | Positive and negative evidence, safe ownership, least privilege and actual limitations |
| Later — M3 v0.3.0 Context-Aware | Sessions, incident timeline, application history, trust, baseline, adaptive profiles | Attribution and notification quality |
| Later — M4 v0.4.0 Monitor & Control | Authenticated authorized IPC and user-authorized response | Revalidation, reversibility, audit, failure/race/security tests |
| Later — M5 v0.5.0 Beta | Dual mode, managed configuration, persistent history, optional integrations, native installer | Install/upgrade/uninstall, accessibility and lifecycle tests |
| Later — M6 v1.0.0 Production | Full repository-wide code/security/unsafe/dependency/supply-chain audit, actual Windows 10/11 acceptance, performance and soak/recovery checks, verified artifacts | All production exit criteria and evidence |

The M0 SCM, protected storage, process-death and empty ETW experiments are retained, not a production installed-mode claim. #46 verified LocalService can create/query/stop its own empty real-time ETW session; no provider activated. Do not extend these experiments before the portable preview unless necessary to remediate a security regression. Screen capture/keyboard interception remain unverified. No new capability claims without evidence. Project license: PolyForm Noncommercial 1.0.0.

Historical M0 evidence and previous roadmap: [M0 discovery archive](docs/M0-DISCOVERY.md). Current technical evidence: [TESTING.md](TESTING.md), [DETECTION_MATRIX.md](DETECTION_MATRIX.md), [checkpoint #2](https://github.com/StanleyLl0yd/trivzor/issues/2). User-visible changes belong in CHANGELOG.md; do not turn README or roadmap into CI logs.
