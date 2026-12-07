# Delivery and lifecycle

ROADMAP.md defines v0.1.0 Technical Preview, v0.2.0 Privacy Monitor, v0.3.0 Context-Aware, v0.4.0 Monitor & Control, v0.5.0 Beta, v1.0.0 Production; patches when justified. A PR artifact is not a public release. The bootstrap Cargo version is not a released product.

## Build and publish

- Reconcile milestone exit criteria, security findings, actual coverage, documented limitations and supported modes.
- Use reviewed Cargo.lock, exact protected-main revision and recorded stable toolchain. Build Windows x64 release; version, executable version output and tag must agree once implemented.
- Pass normal CI, applicable native runtime and lifecycle checks; verify launch and clean exit, then re-extract and retest the package. Actual Windows 10/11 acceptance is mandatory for production.
- Deliver portable ZIP and appropriate native installer for the supported milestone, release notes, checksums, usage/limitations and required third-party notices. Record source head/build checkout, target, toolchain and lockfile identity; PR merge checkout and source head may differ.
- Verify archive integrity, SHA-256, executable and provenance; clearly distinguish signed/unsigned and preview/beta/production. No fabricated signing, unsupported functionality or release status. Publish authorized releases only after exact-main verification. If signing credentials or project license are unresolved, record applicable blocker without inventing either.

## Installation and removal acceptance

Installed Mode is the primary product: visible native service, automatic startup, recovery, session-aware monitoring before login/after logout where supported, ordinary-user UI/tray and history. Closing UI does not stop monitoring. Use restrictive ACLs and authenticated authorized IPC. Administrator must be able to stop/configure/uninstall through supported mechanisms.

Portable Mode is temporary, with explicit privilege/coverage limits, no silent service registration or permanent changes, clear cleanup. M0 snapshot is not the completed mode.

Managed Configuration inspects prerequisites, explains recommended changes, obtains consent, records original values and owned modifications, detects subsequent changes and restores only when safe. Respect GPO/domain/organizational policies; do not overwrite newer administrative settings or repeatedly override centrally managed policy. Continue partial coverage when changes are unavailable.

Validate install/start/session transitions, recovery, upgrade/data migration, rollback/failure and removal. Explain retained history and offer explicit cleanup; do not touch unrelated user files. No bypass of Secure Boot, signing, HVCI or security-product protections. M5 completes dual mode/configuration; M6 verifies production lifecycle.
