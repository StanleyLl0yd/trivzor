# Detection matrix — M0

Status: documented candidate / implemented candidate / runtime verified / unsupported or unknown. No runtime verified detections yet. All require actual Windows 10/11 positive, negative, attribution, coverage, compatibility and failure tests where applicable.

| Capability | Candidate evidence | Prerequisite and limit | Status |
|---|---|---|---|
| Network logon | Security 4624/4625 type 3 | Audit Logon; not necessarily remote human or SMB | implemented candidate |
| Remote interactive logon | 4624/4625 type 10 | Audit Logon; not proof of current RDP session | implemented candidate |
| SMB share | 5140 | Audit File Share; not proof of copy | implemented candidate |
| Share access check | 5145 | Audit Detailed File Share; not proof of file read/copy or outcome without keywords | implemented candidate |
| RDP session lifecycle | TerminalServices channels | session/source correlation needed | documented candidate |
| Remote Registry | object/registry audit + remote context | targeted audit and correlation; local vs remote unresolved | discovery |
| Remote Event Log | supported channels/ETW research | actual remote read attribution unresolved | discovery |
| WMI/WinRM/RPC/DCOM | operational channels / ETW | method and attribution dependent | discovery |
| Screen capture/sharing/recording | supported Windows telemetry research | GDI/DXGI/WGC and alternate methods differ; no universal guarantee | discovery |
| Keyboard interception | supported telemetry research | hooks, polling, raw input and other methods differ; never collect input content | discovery |
| Health/audit degradation | audit changes, log clear, service/sensor health | incomplete snapshot cannot establish uninterrupted coverage | discovery |
| P1/P2 | see PRODUCT.md | per-method experiments required | planned |

References: Microsoft Learn [4624](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4624), [4625](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4625), [5140](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-5140), [5145](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-5145), [Event Log APIs](https://learn.microsoft.com/windows/win32/wes/windows-event-log-functions).

Experiment protocol: authorized isolated Windows machines, baseline audit settings without modification; execute benign controlled actions locally/remote using owned test accounts; check source record and attribution, negative controls, unsupported methods and permission failures. Record OS build, method, sensor settings, observed IDs, success/failure, gap and sanitized evidence. Never publish raw security logs or private content. CI runner compilation is not evidence of real remote detection.

M0 initial research: [Windows Graphics Capture](https://learn.microsoft.com/en-us/windows/apps/develop/media-authoring-processing/screen-capture) documents acquisition by the capturing application, not a system-wide third-party observer contract. [Windows hooks](https://learn.microsoft.com/en-us/windows/win32/winmsg/about-hooks) describe installation/callback behavior, not reliable enumeration of other applications' keyboard interception. Do not install monitoring hooks or collect input. [Registry auditing](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-registry) depends on object auditing; modification events are not evidence of remote origin or of read access. [Event Log APIs](https://learn.microsoft.com/en-us/windows/win32/wes/windows-event-log-functions) support remote sessions but do not by themselves establish telemetry of remote reads. Candidate provider inventory in scripts/probe-telemetry.ps1 is read-only and tests metadata availability only. Next: isolate Windows 10/11 client fixtures and correlate documented, method-specific observations with authorized benign ground truth; unsupported attribution remains unknown.
