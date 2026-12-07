# Detection matrix — M0

Status: documented candidate / implemented candidate / runtime verified / unsupported or unknown. Controlled local 4625 audit-path evidence exists; no verified remote-origin or privacy detections yet. All require actual Windows 10/11 positive, negative, attribution, coverage, compatibility and failure tests where applicable.

| Capability | Candidate evidence | Prerequisite and limit | Status |
|---|---|---|---|
| Network logon | Security 4624/4625 type 3 | Audit Logon; not necessarily remote human or SMB | implemented candidate |
| Remote interactive logon | 4624/4625 type 10 | Audit Logon; not proof of current RDP session | implemented candidate |
| SMB share | 5140 | Audit File Share; not proof of copy | implemented candidate |
| Share access check | 5145 | Audit Detailed File Share; not proof of file read/copy; audit result separately classified from keywords | implemented candidate |
| RDP session lifecycle | TerminalServices channels | session/source correlation needed | documented candidate |
| Remote Registry | 5145 exact IPC$ / winreg endpoint hint | share check only; no RPC execution, registry read/write or host attribution proof | implemented candidate |
| Remote Event Log (legacy) | 5145 exact IPC$ / eventlog endpoint hint | share check only; no RPC execution or log read proof | implemented candidate |
| Remote Event Log (modern) | RPC/TCP, supported channels/ETW research | legacy pipe heuristic cannot cover MS-EVEN6 | discovery |
| WMI/WinRM/RPC/DCOM | operational channels / ETW | method and attribution dependent | discovery |
| Screen capture/sharing/recording | supported Windows telemetry research | GDI/DXGI/WGC and alternate methods differ; no universal guarantee | discovery |
| Keyboard interception | supported telemetry research | hooks, polling, raw input and other methods differ; never collect input content | discovery |
| Health/audit degradation | audit changes, log clear, service/sensor health | incomplete snapshot cannot establish uninterrupted coverage | discovery |
| P1/P2 | see PRODUCT.md | per-method experiments required | planned |

References: Microsoft Learn [4624](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4624), [4625](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4625), [5140](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-5140), [5145](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-5145), [Event Log APIs](https://learn.microsoft.com/windows/win32/wes/windows-event-log-functions).

Experiment protocol: authorized isolated Windows machines, baseline audit settings without modification; execute benign controlled actions locally/remote using owned test accounts; check source record and attribution, negative controls, unsupported methods and permission failures. Record OS build, method, sensor settings, observed IDs, success/failure, gap and sanitized evidence. Never publish raw security logs or private content. CI runner compilation is not evidence of real remote detection.

M0 initial research: [Windows Graphics Capture](https://learn.microsoft.com/en-us/windows/apps/develop/media-authoring-processing/screen-capture) documents acquisition by the capturing application, not a system-wide third-party observer contract. [Windows hooks](https://learn.microsoft.com/en-us/windows/win32/winmsg/about-hooks) describe installation/callback behavior, not reliable enumeration of other applications' keyboard interception. Do not install monitoring hooks or collect input. [Registry auditing](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-registry) depends on object auditing; modification events are not evidence of remote origin or of read access. [Event Log APIs](https://learn.microsoft.com/en-us/windows/win32/wes/windows-event-log-functions) support remote sessions but do not by themselves establish telemetry of remote reads. Candidate provider inventory in scripts/probe-telemetry.ps1 is read-only and tests metadata availability only. Next: isolate Windows 10/11 client fixtures and correlate documented, method-specific observations with authorized benign ground truth; unsupported attribution remains unknown.

### M0 endpoint and audit metadata slice

References: [MS-RRP pipe assignment](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rrp/588030ab-dc10-4f4f-8d45-97ec7a4597dd), [MS-EVEN pipe assignment](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-even/648145da-250e-4c1f-b8e4-8044c1bd4a20), [MS-EVEN6 RPC transport](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-even6/3479d837-b759-4b13-9d5e-4c93eede7cb6), [5145 schema](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5145), [audit keywords](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.eventing.reader.standardeventkeywords).

Only exact case-insensitive documented share format and bare endpoint names are recognized; actual representation and method coverage must be verified on Windows clients. Missing, ambiguous or nonmatching metadata yields no endpoint hint. Success/failure describes the audit record, never completion of the named RPC action. Source is a coarse address hint (loopback / nonloopback / unknown), not proven remote host identity. No raw target path or IP emitted. Two-host authorized experiment: compare legitimate read-only registry and legacy/modern log queries, unrelated share and loopback controls, successful/denied share checks when available, and absent audit settings; use counts and sanitized facts only. No configuration modification without consent.

Baseline runner CI 47908203735 read 128 matching Security records, 21 observations, zero rejected, all 11 provider metadata queries accessible. No controlled action ground truth, so this is native read-path evidence only. Endpoint classification is not runtime validated by that baseline.

Controlled local 4625 fixture in Windows CI (verified on runner): [LogonUserW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-logonuserw), [4625 schema](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625). Positive/negative preflight, actual authentication rejection and exact marker correlation through the native query/render/classification path. No remote-origin claim. CI 47909946079 PASS: matching real local 4625 was classified as failed network logon with failure audit outcome; snapshot 128 examined, 27 observations, zero rejected. This is native Windows Server runner evidence, not Windows 10/11 client or remote-origin validation.

Live Security pull subscription candidate: future matching events only, bounded per-record rendering/parsing, no retained queue or history, explicit error on read/parse failure. Controlled fixture additionally compares live observation with the exact real snapshot record. Runtime results pending. Pull subscription is not verified loss detection or uninterrupted coverage; strict flag is not a guarantee of loss notification in pull mode. No restart recovery, audit setting verification or privacy/remote attribution claim.
