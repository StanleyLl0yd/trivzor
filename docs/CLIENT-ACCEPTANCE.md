# Portable preview — controlled client acceptance

Use the exact extracted candidate on a Windows 10/11 machine that you own or are authorized to test. Prefer a disposable test account or personal test machine. Follow organizational policy; do not change privacy, audit, firewall, execution or remote-access settings for this test. No test creates a remote connection. No content or screenshots from a real user session are required.

## Preparation

- Verify archive SHA-256 against the accompanying published checksum; keep the exact version, checkout and GUI/CLI SHA-256 from BUILD.txt.
- Run CLIENT-CHECK.ps1 if permitted. Keep only the allowlisted report; it never includes app names, timestamps, addresses or PIDs. A matching hash is consistency, not publisher authentication. A completed probe requires a successful exit and distinct expected aggregate rows; duplicate or missing summary rows are incomplete. Completion never establishes sensor coverage or absence of activity. `CLIENT-CHECK.ps1 -SelfTest` checks synthetic aggregate shape only, without opening package files or launching diagnostics.
- Start Trivzor as an ordinary user. Verify Overview, Coverage & Health, language switching and ordinary close/relaunch. Verify the actual Windows version/build.

## Camera and microphone (separate controls)

1. Select one permitted local test application that can exercise the relevant device. Close it and wait for two 10-second refresh periods. Record whether the existing Windows usage row is missing, ended or open, and whether it changes during this idle interval. Other apps may cause unrelated changes; mark such evidence inconclusive.
2. In the test application, explicitly start a camera preview or microphone test using a silent/neutral environment. Do not capture or save a recording; no media is needed for evidence. Keep the device in use for at least 20 seconds. Observe the row locally and whether Windows shows the corresponding device use. Verify that the displayed application label matches the selected application (basename/package label, not a verified publisher identity). Do not share that label.
3. Stop the test activity, exit the application, and allow at least two refresh periods. Verify whether the displayed start/stop record updates and an ending time appears. If access is blocked, the device/app is absent, the row is not shown within the display limit, or the Windows record does not update, report unavailable/inconclusive, not absence of monitoring or proof of inactivity.
4. Repeat for the other device. Do not treat an unchanged stop=0 record as proof of current usage. Do not inspect other users' hives or modify ConsentStore.

Optional aggregate companion: run the current repository's `scripts/client-check.ps1 -PackageDirectory <extracted-directory> -DeviceControl camera` (repeat with `microphone`). It can sample an unchanged v0.1.0 package; verify the archive checksum first. The helper validates both executable hashes, then prompts for the three manual phases above and launches only read-only `consent-health` twice per phase. It does not open a device, start a test app or change settings. Keep the device active until both during samples complete. A consistent aggregate result requires two stable samples in each phase, exactly one additional open record during use and a matching new or updated ended record afterwards. Missing, partial, invalid, unstable or nonmatching counts are inconclusive; unrelated app changes can still produce matching aggregates. Complete the selected-app row and independent Windows device-use checks above. Share only the fixed phase/outcome status and build identity, not app labels or usage timestamps. The helper is included in future portable packages, not retroactively in the published ZIP.

A positive requires the corresponding Windows usage-record transition observed during the controlled action; idle non-change is a negative control for that selected app only. This is method-specific metadata evidence, not proof of recording or full coverage.

## Release identity

For v0.1.0, execute physical and visual acceptance after publication using the exact published ZIP and checksum. Record its release version and BUILD.txt identity. Hosted artifacts can support engineering validation but do not substitute for acceptance of the published build. Report limitations and failures; do not change the published artifact.

## Current-session Terminal Services remote-control indication

Use only an existing, separately authorized shadowing workflow on an owned/test client, without enabling services, changing settings or granting access for the check. If it is unavailable, report inconclusive. The helper does not establish a connection, send input or end another session.

Run the current repository's `scripts/client-check.ps1 -PackageDirectory <extracted-directory> -RemoteControl` against the exact published package (or future extracted candidate). Independently confirm the same selected local session is not shadowed, is shadowed, then is no longer shadowed. Keep each state stable for both prompted samples and compare the local Trivzor indication. The helper checks two read-only `sessions` samples per phase. A consistent indication transition needs not_reported / reported / not_reported; missing, unknown, unstable or nonmatching states are inconclusive. Zero is not proof of absence or metric availability; the indication is method-specific and never proves input, recording or other remote-control methods.

## Remote-access inventory

For automated numeric netstat comparison, run the current repository's `scripts/client-check.ps1 -PackageDirectory <extracted-directory> -InventoryCompare` (keep the companion `inventory-netstat.ps1` beside the script). It verifies package hashes, samples local numeric netstat immediately before and after the same read-only CLI inventory, and reports separate IPv4/IPv6 fixed-listener and established-peer aggregate outcomes. Changed, mismatched and unavailable are never counted as matches. Unknown/localized TCP state labels or no rows are inconclusive; use the manual comparisons below when unsupported. No networking action or raw address/PID output. The published v0.1.0 ZIP remains unchanged.

- Compare sampled IPv4 and IPv6 listener counts with numeric Windows netstat (`netstat -ano -p tcp` and `netstat -ano -p tcpv6`) and Get-NetTCPConnection -State Listen (local comparison only). Hosted CI observed a CIM/netstat discrepancy on three IPv4 wildcard rows; if sources disagree on a client, record it separately rather than silently treating either source as complete. Check conventional ports 22, 445, 3389, 5985 and 5986; group loopback, wildcard and other addresses without sharing addresses or PIDs. Compare only when independently sampled counts are stable before/after Trivzor refresh.
- Compare fixed SCM name states with Get-Service for the same names. Missing service name is not proof of product absence. Compare known running process basename hints locally; do not start remote tools, enable services or alter configuration for testing.
- Report unavailable/changed/inconclusive separately. A wildcard or nonloopback listener is not proof of network reachability; a process-name match is not proof of publisher identity or a remote session.

## Shareable results (no raw identifiers)

```text
Windows build:
Package version / checkout / GUI and CLI hashes:
Ordinary-user launch/navigation/language/close-relaunch: pass | fail | inconclusive
Camera aggregate transition (optional): consistent | inconclusive
Camera idle control: unchanged | changed | unavailable
Camera controlled start/end record: observed | not observed | inconclusive
Microphone aggregate transition (optional): consistent | inconclusive
Microphone idle control: unchanged | changed | unavailable
Microphone controlled start/end record: observed | not observed | inconclusive
IPv4/IPv6 fixed listener comparisons (netstat): matched / changed / mismatched / unavailable
IPv4/IPv6 established peer comparisons (netstat): matched / changed / mismatched / unavailable
Stable IPv4/IPv6 fixed listener comparisons (CIM): matched count / compared count / source disagreements
Stable fixed service comparisons: matched count / compared count
Known-tool name hint comparisons: matched count / compared count
Terminal Services shadowing independently confirmed (idle/during/after): yes | no | inconclusive
Terminal Services remote-control indication transition: consistent | inconclusive
Coverage limitations visible: yes | no
```

Include only these outcomes and the sanitized CLIENT-CHECK report if desired. Never include app labels, exact usage timestamps, raw IP addresses, PIDs, file paths, personal names, audio or video.
