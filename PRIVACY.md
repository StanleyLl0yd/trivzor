# Privacy

Local First, no accounts or mandatory network. Never collect actual keystrokes, passwords, tokens, cookies, screenshots/screen recordings, microphone audio, camera imagery, clipboard or sensitive file contents. Minimize metadata; no production fixtures. No developer telemetry. M0 reads selected Windows audit records into bounded memory and outputs only numeric record ID, event ID/category and coarse audit/endpoint/source hints (no raw IP or target path). Candidate health observations additionally retain only event category, record/event ID and audit outcome; UI retains saturating per-run category counts, not actor identity or payload. No storage or outbound communication.

Planned SQLite storage: 90 days, 1 GiB configurable budget, pinned incidents subject to visible constraints, eligible cleanup, JSON/CSV/HTML export. ACLs and appropriate integrity protections, not absolute protection against admin. Export and opt-in integrations explicit, credentials protected via OS facilities, minimal authorized metadata. No automatic uploads.

The M0 live/UI candidate retains only up to 24 normalized observations in volatile UI memory; no persistent history, transmission or captured content. Closing the portable UI ends monitoring. Coverage and loss remain unknown.

M0 local WTS session snapshot candidate reads only session ID, connection state and protocol scalars; aggregates counts without retaining IDs or dereferencing session names, and never requests user/client names, addresses or session content. No remote session is opened. Unknown or changing responses remain explicit.

Session lifecycle Security 4778/4779 candidate uses only record ID, event ID/category and audit keywords with strict provenance/version; no account, client, session name/address or logon ID retained or interpreted. Generic session state change is not proof of remote origin.

WTS refresh uses only a coalesced change hint; session notification IDs are not retained, emitted or used for attribution. Re-read the same bounded local WTS scalar metadata; no new identifying fields or content.

Experimental DXGI observer uses only validated provider/event header fields, counts by own/System/other emitter class, never retains external PID or event payload/extended data, no frame or pixel access, no trace file. The short diagnostic is compiled only in a separate non-default hosted CI fixture, never in the distributed portable executable. Normal stop is required; forced termination may leave an owned trace active and is a blocker for promoting the controller into a client build.
