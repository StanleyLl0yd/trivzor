# Dependencies

Use stable Rust 2024, a reviewed toolchain configuration and committed Cargo.lock. Establish an explicit minimum Rust version only if supported by actual dependency compatibility; do not inherit another project's MSRV or compiler pin blindly. Normal CI and releases use --locked after bootstrap.

| Candidate | Responsibility | Boundary |
|---|---|---|
| roxmltree = 0.20.0 | bounded Windows event XML parsing | private core parser |
| windows-sys = 0.61.2 | native Windows Event Log API | Windows-only FFI |

These are initial manifest choices, not an audited or approved dependency graph. Verify resolution, advisories, licenses, feature flags and compatibility. Use narrowly enabled features and keep foreign types inside adapters. SQLite, windows-rs and Windows CNG/DPAPI may be introduced for actual product needs. No mandatory external runtime, Electron, WebView, .NET, browser engine or cloud service. Prefer mature cryptographic implementations.

For changes: justify the current need, review upstream and transitive dependencies, commit the reviewed lockfile delta and run relevant build/test/security gates. Pin Git dependencies to exact revisions and actions to full immutable SHAs. Use RustSec, dependency review, CodeQL or supported equivalent and secret/workflow checks as applicable; do not accumulate redundant scanners. Document necessary exceptions with rationale, scope and review condition. Package actual Windows runtime dependency licenses/notices and provenance.

No project license is approved yet; do not infer one from Rarog or Zorya. Dependency evaluation and unrelated development may proceed.

M0 resolved registry inventory: roxmltree 0.20.0, windows-sys 0.61.2, windows-link 0.2.1 (transitive), all MIT OR Apache-2.0. RustSec cargo-audit 0.23.0 and inventory gate passed in CI 47911752219 and 47912016941 with the same Cargo.lock. CI installs the audit tool from its locked registry release and checks the exact resolved application inventory; the advisory database is current at execution. The audit tool's own locked dependencies produced a yanked pin-project-lite 0.2.17 warning; this is not an application dependency. Review and include upstream license texts/notices with distributed artifacts. No additional application dependency.

Live subscription and native UI add only windows-sys API features for event signaling, windowing, focus and GDI; the resolved registry inventory and Cargo.lock are unchanged.

Experimental DXGI diagnostic compiles ETW/Time/Console API features only under the explicit non-default `ci-privacy-probe` feature; default runtime dependency features unchanged, ETW/Time remain available to tests. No new registry package or lockfile change. Test-only D3D11 fixture stays excluded from application builds; neither the controller nor experimental command is present in the ordinary portable executable.

Portable tray candidate enables only the additional Win32_UI_Shell feature of the already pinned windows-sys 0.61.2 for Shell_NotifyIconW; no new crate or runtime dependency. Native version-4 notification icon registration and removal are paired; shell failure remains explicit.
