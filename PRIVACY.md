# Privacy

Local First, no accounts or mandatory network. Never collect actual keystrokes, passwords, tokens, cookies, screenshots/screen recordings, microphone audio, camera imagery, clipboard or sensitive file contents. Minimize metadata; no production fixtures. No developer telemetry. M0 reads selected Windows audit records into bounded memory and outputs only numeric record ID, event ID/category, validated optional UTC log-record time (candidate) and coarse audit/endpoint/source hints (no raw IP or target path). Candidate health observations additionally retain only event category, record/event ID, audit outcome and optional validated log-record time (candidate); UI retains saturating per-run category counts, not actor identity or payload. No storage or outbound communication.

Planned SQLite storage: 90 days, 1 GiB configurable budget, pinned incidents subject to visible constraints, eligible cleanup, JSON/CSV/HTML export. ACLs and appropriate integrity protections, not absolute protection against admin. Export and opt-in integrations explicit, credentials protected via OS facilities, minimal authorized metadata. No automatic uploads.

The M0 live/UI candidate retains only up to 24 normalized observations in volatile UI memory; no persistent history, transmission or captured content. Closing the portable UI ends monitoring. Coverage and loss remain unknown.

M0 local WTS session snapshot candidate reads only session ID, connection state and protocol scalars; aggregates counts without retaining IDs or dereferencing session names, and never requests user/client names, addresses or session content. No remote session is opened. Unknown or changing responses remain explicit.

Session lifecycle Security 4778/4779 candidate uses only record ID, event ID/category and audit keywords with strict provenance/version; no account, client, session name/address or logon ID retained or interpreted. Generic session state change is not proof of remote origin.

WTS refresh uses only a coalesced change hint; session notification IDs are not retained, emitted or used for attribution. Re-read the same bounded local WTS scalar metadata; no new identifying fields or content.

Experimental DXGI observer uses only validated provider/event header fields, counts by own/System/other emitter class, never retains external PID or event payload/extended data, no frame or pixel access, no trace file. The short diagnostic is compiled only in a separate non-default hosted CI fixture, never in the distributed portable executable. Normal stop is required; forced termination may leave an owned trace active and is a blocker for promoting the controller into a client build.

Bounded event-time candidate: retain only the validated UTC log-record timestamp to whole seconds (`TimeCreated/@SystemTime`) alongside the existing normalized observation. No arbitrary raw timestamp string, account, address, path or content retained. Missing, ambiguous, malformed or unsupported timestamps are unknown, not replaced with the current time. No persistent history or outbound communication introduced. The timestamp is local log metadata, not trusted evidence of the time of an underlying action.

Terminal Services history candidate counts only handles returned by exact fixed local channel/provider/version/event filters. No rendering of headers or payloads, user/address/session IDs, timestamps, record IDs or private content from these channels; only bounded category counts and unavailable states in memory and UI/CLI.

Terminal Services live candidate handles only fixed-filter callback action and borrowed nonzero handle validity; no render, handle retention, raw record headers, payloads, usernames, addresses, timestamps, identifiers or session correlation. Only fixed per-kind counters/native status in memory and UI/CLI.

Local SMB server-session candidate requests only NetSessionEnum level 0; returned client-name buffer is never dereferenced or retained, immediately freed even on partial result. Only returned entry count and sample status are displayed. No usernames, addresses, filenames, file content, session IDs, share enumeration, network connection or stored history in production.

Portable-first ConsentStore candidate: current-user HKCU webcam/microphone only, direct packaged and NonPackaged children, fixed read-only QWORD pair, double-read consistency check, bounded enumeration 128 per branch, latest six displayed per device with basename/package label only and UTC times. Open record (stop=0) may be stale; ended record is Windows metadata, not proof of recording. Missing/partial/invalid distinct, no identity attribution beyond record label, no paths, no media, no policy changes, no persisted history. UI refresh every ten seconds with existing bounded worker and timeout; counts-only CLI consent-health. Actual positive/negative Windows client evidence pending. Diagnostics intended for sharing omit app labels and timestamps. No other-user hive access.
