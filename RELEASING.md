# Delivery and lifecycle

ROADMAP.md defines v0.1.0 Technical Preview, v0.2.0 Privacy Monitor, v0.3.0 Context-Aware, v0.4.0 Monitor & Control, v0.5.0 Beta, v1.0.0 Production; patches when justified. A PR artifact is not a public release. The bootstrap Cargo version is not a released product.

## Build and publish

- Reconcile milestone exit criteria, security findings, actual coverage, documented limitations and supported modes.
- Use reviewed Cargo.lock, exact protected-main revision and recorded stable toolchain. Build Windows x64 release; version, executable version output and tag must agree once implemented.
- Pass normal CI, applicable native runtime and lifecycle checks; verify launch and clean exit, then re-extract and retest the package. Actual Windows 10/11 acceptance is mandatory for production.
- Deliver portable ZIP (no installer required for v0.1.0) and appropriate native installer for later supported milestones, release notes, checksums, usage/limitations and required third-party notices. Record source head/build checkout, target, toolchain and lockfile identity; PR merge checkout and source head may differ.
- Verify archive integrity, SHA-256, executable and provenance; clearly distinguish signed/unsigned and preview/beta/production. No fabricated signing, unsupported functionality or release status. Publish authorized releases only after exact-main verification. Include the approved PolyForm Noncommercial 1.0.0 project license and third-party notices. If signing credentials are unavailable, explicitly label the authorized portable technical preview unsigned; production signing requirements remain unchanged.

## Technical preview publication and subsequent client acceptance

Owner-approved order (revised 2026-12-13): after the owner-approved 2026-12-16 first-release scope in ROADMAP.md (unsupported core privacy methods stay inactive, publisher verification deferred), publish v0.1.0 from the exact protected-main revision that passes all required engineering, native hosted, security, provenance and extracted-package gates. Physical and visual Windows client acceptance follows publication on that exact release; it is not a pre-publication gate for v0.1.0 only. Release notes must explicitly identify the technical preview, unsigned status if applicable, unverified device use, attribution and coverage limitations, and pending Windows client/visual acceptance. Authentic screenshots/demo may follow acceptance; never fabricate them. Publish v0.1.0 as a normal GitHub Release (prerelease=false), using a dedicated one-version publication workflow triggered only after successful CI on the exact signed protected main. Only that trusted publication job may request contents:write; normal CI and PR jobs remain read-only. Verify run/job identities, exact main/tree, package SHA-256, internal provenance and executable hashes before upload, with no execution of artifact contents in the publication job. Never overwrite an existing release or tag. Keep the published archive and checksums immutable; use a numbered patch for remediation. Physical acceptance and all production requirements remain unchanged for production.

## Installation and removal acceptance

Installed Mode remains a long-term product goal, deferred beyond the first portable preview: visible native service, automatic startup, recovery, session-aware monitoring before login/after logout where supported, ordinary-user UI/tray and history. Closing UI does not stop monitoring. Use restrictive ACLs and authenticated authorized IPC. Administrator must be able to stop/configure/uninstall through supported mechanisms.

Portable Mode is temporary, with explicit privilege/coverage limits, no silent service registration or permanent changes, clear cleanup. M0 snapshot is not the completed mode.

Managed Configuration inspects prerequisites, explains recommended changes, obtains consent, records original values and owned modifications, detects subsequent changes and restores only when safe. Respect GPO/domain/organizational policies; do not overwrite newer administrative settings or repeatedly override centrally managed policy. Continue partial coverage when changes are unavailable.

Validate install/start/session transitions, recovery, upgrade/data migration, rollback/failure and removal. Explain retained history and offer explicit cleanup; do not touch unrelated user files. No bypass of Secure Boot, signing, HVCI or security-product protections. M5 completes dual mode/configuration; M6 verifies production lifecycle.

## Early client validation artifact

Hosted Windows CI assembles an explicitly unsigned portable ZIP. A CI artifact alone is not a GitHub Release or M1 acceptance; publication of the exact verified package requires the separate release gate. Build from the exact checkout in release mode, include upstream dependency license texts, bilingual start instructions, checkout/tree/toolchain/lockfile/executable provenance and archive SHA-256. Re-extract, compare all file hashes and smoke version, health and WTS from the archive. Keep retention short; no release credentials or publishing permission. The owner plans practical Windows 11 acceptance on the published first portable technical preview rather than separate manual engineering probes. Public release requires approved hosted engineering/security criteria and licensing; physical/visual acceptance follows publication for this preview only. Client UI, actual remote detection, privacy sensors and installed-mode requirements remain open.

Client remediation candidate: package `trivzor.exe` GUI subsystem and `trivzor-cli.exe` console diagnostics from the same locked source; independently verify PE machine/subsystem, both unsigned identities and file hashes, re-extract all files, smoke CLI version/health/sessions/counts-only snapshot and GUI normal close. Separate build directories prevent accidentally packaging a CI diagnostic feature. First client launch alone is not full M0 or M1 acceptance.

Windows executable metadata is a mandatory package gate: both GUI and CLI carry RT_VERSION generated from Cargo's canonical numbered version, matching fixed four-part file/product versions, Trivzor product name, role-specific description and original filename, approved public pseudonym Stanley Lloyd and copyright notice, and English Unicode translation. Validate using Windows FileVersionInfo on the exact extracted executables. This does not imply Authenticode signing or a published release/license.
