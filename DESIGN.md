# Design

Modern Native Minimalism + Quiet Security. The owner-approved visual references supplied on 2026-12-08 define the product design. Use [BRAND.md](BRAND.md) and its canonical vectors. Do not replace the approved concept with a different visual identity without explicit owner approval. Implementation and usability testing remain necessary.

## Main window

Native Win32 controls; Direct2D/DirectWrite only when justified. Light / Dark / System, Standard / Expert (same detection depth), Compact / Comfortable. The approved Overview concept is a compact desktop window with a branded title strip (symbol, lowercase wordmark, standard minimize/maximize/close), a separator, narrow persistent left navigation and a main content area.

- Left navigation: Overview, Activity, Applications, Rules, History, Settings; separate divider and Sensors / Coverage & Health entry immediately accessible. Use monochrome line icons and a restrained Teal selection surface.
- Overview: heading, explicit monitor status (icon plus localized text), current profile (Balanced + Adaptive by default), two compact metrics for attention-required items and remote sessions, 24-hour activity histogram with severity accents, then recent events with category icon, event title, secondary time and relevant application/source context and detail chevron.
- Bottom status strip: service state with icon and text on the left, mode and version on the right. No false normal state. Numbers and example events in the approved design reference are fictional design data, not verified product capabilities.
- Efficient tables, search, filters, timeline and evidence detail. Closing main window must not stop installed monitoring. Portable mode is explicitly temporary.
- Dark theme: Night canvas, Slate panels, light foreground, secondary #9BAEBE, Mint accents. Light theme: Frost canvas, dark foreground, Teal accents, accessible semantic variants. Severity never color alone.

## Typography at 96 DPI

| Element | Font | Size |
|---|---|---|
| Wordmark | Custom geometric sans-serif concept | vector lockup |
| Main UI | Segoe UI | 13–14 px |
| Section headings | Segoe UI Semibold | 22–24 px |
| Secondary text | Segoe UI | 11–12 px |
| Technical data | Consolas | 12–13 px |
| Metrics | Segoe UI Semibold | 28–32 px |

Windows 11 may use Segoe UI Variable, Windows 10 uses Segoe UI. No additional bundled fonts.

## Design system

| Element | Requirement |
|---|---|
| Themes | Light / Dark / System |
| Panels | 8 px radius |
| Buttons | 6 px radius |
| Spacing grid | 4 px |
| Icons | Monochrome line icons, 1.5–2 px stroke at reference size |
| Shadows | Minimal |
| Gradients | None |
| Blur / transparency | Optional only |
| Animation | Functionally justified only |
| Density | Compact / Comfortable |
| Scaling | High DPI, multi-monitor |
| Accessibility | Keyboard, UI Automation, contrast themes |
| Localization | RU / EN |

Expert mode is denser and more informative, not a separate design or reduced detection in Standard. Native accessibility takes precedence. Actual client visual, scaling, contrast and accessibility acceptance remain open.

## Current prototype

M0 native UI prototype (candidate): resizable standard Win32 top-level window and read-only native text control. It displays future Security observations, audit/endpoint/source hints, total counts, bounded recent observations (24) and explicit unavailable/incomplete/unknown coverage. No privilege elevation or background service. UI drains normalized observations from a bounded push queue using bounded batches and message/event waiting; closing ends this temporary portable monitor. English technical prototype; full RU/EN, Standard/Expert, theming, typography, DPI, navigation, iconography, keyboard/accessibility and client visual acceptance remain open. No production visual compliance claim.

M0 coverage update candidate: one-shot startup audit policy snapshot, three explicit categories and unknown/unavailable text in the native read-only control. Query runs on a detached worker without GUI handles; bounded one-message channel, ten-second UI deadline, no repeated queries, no polling after result/timeout except the existing active sensor health check. Closing the window does not wait for policy API completion. Policy status is point-in-time and never a coverage or safety guarantee. Actual interactive client, localization and theme acceptance remain open.

M0 recovery candidate: temporary portable UI displays interruption count, finite reopen attempt budget and persistent warning that earlier gaps are not recovered. A failed active subscription is automatically reopened at most three times with increasing delay; no automatic elevation, policy changes, replay or background service. Initial open failure and exhausted/denied recovery remain explicitly unavailable. Full approved Overview and installed-mode resilience remain planned.

M0 session snapshot candidate adds a separate one-shot native worker to the portable activity window. Startup RDP/console/disconnected-protocol/other/unknown counts are explicitly sampled and not live coverage. The audit worker remains independent; each receiver is bounded and abandoned on the existing ten-second startup deadline or window close. No polling after both startup reads complete beyond the existing sensor loop, no session names or client metadata. Actual client visual and RDP acceptance pending.

Portable WTS refresh candidate replaces startup-only session counts with the most recent bounded sample. Local window notifications and relevant Security observations trigger coalesced refresh; pending/unavailable states replace stale counts, no periodic WTS polling. Registration failure is explicit, actual client notification delivery and accessibility remain unverified.

Portable startup history candidate: current live observations and separate bounded startup history are shown in one native read-only control. The historical section has explicit sample/limit/error state, can overlap live records, and does not change live counters or imply gap recovery. Independent one-shot worker; no persisted history or added personal data. Native packaged launch/normal close gate pending.

Client compatibility candidate: standalone GUI PE subsystem eliminates automatic console allocation; separate trivzor-cli.exe for explicit diagnostics. Modal native error if GUI launch fails, no silent elevation. Sticky live rejected count/reason and startup rejection summary distinguish incomplete coverage from absence of activity. Full visual identity implementation remains pending.

Native branding candidate: checked-in canonical Night/Mint ICO embedded in the EXE, loaded as the native class large/small icon for window title, taskbar and shell. No external icon file needed at runtime; tray state icons and approved Overview layout remain future work. Packaged icon extraction and class handles must pass hosted CI; client visual acceptance is separate.

Native Overview first slice (candidate): persistent left navigation with four functional native buttons (Overview, Activity, History, Coverage & Health), selected-page text marker, Segoe UI heading, separate always-visible coverage/subscription state and real per-run observation/rejection/interruption counts, read-only selectable page content, and bottom portable/no-service/version strip. Overview shows bounded recent live events and sampled WTS state; History remains separate from live counts; Coverage contains the full sensor/audit/recovery diagnostic. Native system colors and controls preserve system contrast behavior; no unsupported pages, fictional metrics, profile controls or 24-hour histogram. Keyboard routing via native dialog messages. Resizable with minimum tracking size. This is a functional intermediate layout, not full approved Quiet Security visual acceptance: branded light/dark themes, RU/EN, line icons, event tables, density and high-DPI/client validation remain open.

Portable tray candidate: visible notification-area icon for incomplete/unknown coverage, meaningful tooltip distinguishes available Security subscription from unavailable subscription. Native version-4 shell registration, mouse/keyboard activation restores the main window; right-click also restores it for review/exit. Closing the main window still ends portable monitoring and removes the icon; minimizing is not hidden persistence. Shell registration failure is explicit in the footer; coalesced TaskbarCreated broadcast requests re-registration without weakening UIPI or changing Explorer settings. Shell acceptance, elevated-client Explorer restart delivery, actual rendering and installed service independence require further evidence. No installed service, background autorun, hidden monitoring, privilege escalation or additional sensor claims.

Owner client acceptance of Overview (2026-12-09): all four pages function under ordinary and elevated launches. Elevation/readability refinement candidate adds a persistent process token elevation indicator (Standard/not elevated, Elevated/administrator, unknown on failed or invalid query), fixes literal ampersands in native navigation and heading captions, introduced owned 16 px Segoe UI body font with system fallback (superseded by owner-approved 14 px in the native appearance slice), wider navigation, roomier status/footer and edit margins. The indicator describes the actual process token only, never effective telemetry access or safety. No privilege change or automatic elevation. Native system controls/colors remain for this slice; full branded themes and actual client DPI/visual acceptance remain open.

Native appearance first slice: accessible native Theme button cycles System (OS control colors), Light (Frost canvas/white panels/Teal headings), Dark (Night canvas/Slate panels/Mint headings). Native selectable EDIT and standard button chrome, no undocumented theme APIs. Per-window owned GDI brushes, refresh on system settings/color/theme change; active high contrast or failed query/brush allocation retains native system colors and labels fallback. Theme choice is temporary per window; persistent settings, Windows app-mode detection, full themed button/title/scrollbar surfaces, approved line icons, density, localization and DPI/visual acceptance remain open. No change to sensing, coverage or privileges.

Owner refinement (2026-12-09): main UI font Segoe UI 14 px at reference 96 DPI, replacing 16 px; heading size unchanged. Per-monitor DPI scaling remains required, not established by this font adjustment. Full bilingual UI and user-facing diagnostic output: Windows display UI language default (Russian for ru, English fallback), explicit System / English / Русский override with saved preference; keep event IDs, error codes, and technical identifiers intact. Use typed evidence independent of localized presentation; natural Russian and English wording. Localization is a required subsequent implementation slice, not yet shipped.

Bilingual presentation candidate: select initial presentation language before starting native UI/workers, from Windows current-user display UI language (GetUserDefaultUILanguage, Russian primary LANGID 0x19, English fallback) or explicit first argument --lang=en / --lang=ru / --lang=system. No system configuration mutation. The four pages, heading/window title, footer/elevation, theme choice/fallback, tray tooltip, audit and session status, startup/live observations and CLI human-readable output have paired Russian/English wording. Render normalized enum variants directly; retain IDs, numeric codes, machine-readable counts-only keys and technical/native diagnostic details. No locale-dependent parsing or authorization. Complete technical error-detail localization, future Settings and notifications, visual/DPI/keyboard acceptance remain open. See https://learn.microsoft.com/windows/win32/api/winnls/nf-winnls-getuserdefaultuilanguage for the documented UI-language source.

Owner correction: language changes apply immediately, without restarting monitoring. Native language button cycles System / English / Russian; CLI --lang overrides the saved default for a launch. Localized status messages are bounded paired presentations; audit and WTS data and startup observations are sampled once and rendered in both languages from the same evidence, never reread for translation. Live observations remain typed. Switching refreshes the current page, captions, title, privilege/status footer, theme caption and tray tooltip, without touching sensor or recovery state. Explicit theme/language selections are stored as two validated DWORD values under HKCU\\Software\\Trivzor\\Appearance; reads never create the key. Unavailable settings are visible, and invalid preferences fall back to System. Test windows do not save production preferences. Full Settings screen, native system dark-mode detection and visual/DPI acceptance remain open. No automatic restart.

Native DPI candidate: optional documented User32 APIs resolved from the already-loaded module; UI-thread Per Monitor V2 context where supported (Windows 10 version 1703+), existing OS mode otherwise. Actual window DPI scales 14 px main text, 22 px heading, layout dimensions, edit margins, initial and minimum size. WM_DPICHANGED applies the suggested rectangle; the owner loop replaces both fonts only after allocation succeeds and releases old handles after assigning new ones. No OS display setting, process-wide default or sensor change. Native current-DPI font metrics and synthetic dimension rounding tests; actual multi-monitor DPI transitions, extreme display/work-area layout and visual acceptance remain open. References: https://learn.microsoft.com/windows/win32/hidpi/wm-dpichanged and https://learn.microsoft.com/windows/win32/hidpi/dpi-awareness-context.

Portable-first overview candidate: reuse the same bounded cached bilingual samples, no extra native reads. First page emphasizes separate RDP/SMB samples, camera/mic record counts and one most relevant displayed row per device, five fixed listener-port summaries with explicit partial-family state, known-tool name hints and running fixed service names. Detailed rows remain in Coverage & Health; active/partial/unavailable/pending states stay explicit. Screen/keyboard not monitored, no reachability or session inference. Native appearance unchanged. Regression test checks compact/full text, RU/EN and pending-state replacement. Native/physical acceptance pending.

Hosted-only visual evidence candidate: ignored Rust test renders the actual native Window::new / render Overview with explicit synthetic inactive sensor data in both English/Russian and Light/Dark. Same-process own HWND verified, bounded private 32-bit DIB and documented PrintWindow only (no desktop/window enumeration, BitBlt fallback, actual user data, sensor activation or production screenshot feature). Exact palette presence checked before writing four opaque BMPs to a fresh fixed runner-temp directory; artifact separate from portable package, native runtime and visual review pending. No new runtime dependency or Windows feature; Xps binding test-only. This is native UI fixture evidence, not production binary or physical client visual acceptance. Microsoft contract: https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-printwindow .

Native appearance refinement: keep the existing native BUTTON handles, labels, keyboard/dialog routing and command identity. Explicit Light/Dark themes use bounded owner-drawn button surfaces with existing palette, selected text marker, focus rectangle and pressed accent; System/high contrast returns native pushbutton painting. Documented DWM caption and text colors are best-effort per-window on supported Windows 11 builds; reset to native defaults when unsupported or System/contrast is active. No private theme APIs or global settings. Button labels wrap within the measured text bounds when they fit, with a centered ellipsis fallback. The native fixture checks the panel and expected interior foreground color separately for all six actual button regions (not text recognition), and the native theme test checks restored styles and independent windows. Physical title bar, DPI, accessibility and client acceptance remain pending; not a new sensor or coverage claim. References: https://learn.microsoft.com/windows/win32/controls/button-styles ; https://learn.microsoft.com/windows/win32/api/dwmapi/ne-dwmapi-dwmwindowattribute .

Owner acceptance 2026-12-16: the current intermediate native branded UI is sufficient for v0.1.0 publication. Do not delay the release for visual polishing. Full branded layout, cards, navigation icons, histogram, event tables and client visual/DPI acceptance remain open for subsequent milestones. No redesign or new visual compliance claim.

M2 native metric-card candidate: replace the single counter strip with three separate native STATIC label/value pairs for this run's typed observations, rejected records and interruptions. Existing heading/body fonts and palette, native system/high-contrast fallback, DPI-scaled layout, RU/EN re-render, full evidence text and all four pages retained. No new sensor, worker, timer, dependency, or privilege. Remove obsolete M0 suffix from visible title and update exact package launch checks. Test actual native control text in both languages and each card region's palette/foreground in the existing hosted visual fixture. Native and physical acceptance pending; not the complete branded dashboard.

M2 device-usage time presentation candidate: capture the current Windows dynamic time-zone configuration once per existing bounded ConsentStore sample, convert displayed UTC FILETIMEs with SystemTimeToTzSpecificLocalTimeEx, and show the applicable numeric UTC offset. Conversion failure falls back to explicitly labeled UTC; invalid time is unknown. Preserve original UTC timestamp pairs, ordering, count-only CLI contract and stale-record warnings. Cache formatted times before bilingual compact/full rendering. No additional sampling timer, persistence, collection or policy changes. Native verification pending.

Verified #81 compact Overview: grouped cached WTS/SMB/inventory before camera/microphone and monitoring health; independent unknown WTS classification, partial SMB and scoped remote-control caveats retained. Native CI 49840775014 PASS and actual four 900x640 EN/RU light/dark synthetic renders inspected; full details remain in Coverage & Health, Russian detail may require scrolling. No full branded UI or physical acceptance claim. #80 native timestamp and independent exact-main CI 49821492749 PASS.
