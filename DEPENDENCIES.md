# Dependencies

Use stable Rust 2024, a reviewed toolchain configuration and committed Cargo.lock. Establish an explicit minimum Rust version only if supported by actual dependency compatibility; do not inherit another project's MSRV or compiler pin blindly. Normal CI and releases use --locked after bootstrap.

| Candidate | Responsibility | Boundary |
|---|---|---|
| roxmltree = 0.20.0 | bounded Windows event XML parsing | private core parser |
| windows-sys = 0.61.2 | native Windows Event Log API | Windows-only FFI |

These are initial manifest choices, not an audited or approved dependency graph. Verify resolution, advisories, licenses, feature flags and compatibility. Use narrowly enabled features and keep foreign types inside adapters. SQLite, windows-rs and Windows CNG/DPAPI may be introduced for actual product needs. No mandatory external runtime, Electron, WebView, .NET, browser engine or cloud service. Prefer mature cryptographic implementations.

For changes: justify the current need, review upstream and transitive dependencies, commit the reviewed lockfile delta and run relevant build/test/security gates. Pin Git dependencies to exact revisions and actions to full immutable SHAs. Use RustSec, dependency review, CodeQL or supported equivalent and secret/workflow checks as applicable; do not accumulate redundant scanners. Document necessary exceptions with rationale, scope and review condition. Package actual Windows runtime dependency licenses/notices and provenance.

No project license is approved yet; do not infer one from Rarog or Zorya. Dependency evaluation and unrelated development may proceed.
