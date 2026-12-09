# Security

Report vulnerabilities privately through an authorized GitHub reporting mechanism when available; do not include sensitive data in public issues.

Least privilege; separate service/UI; authenticate and authorize privileged IPC; validate bounded untrusted inputs; explicit target revalidation and consent for disruptive actions. Review ACLs, installer/upgrade/uninstall, DLL loading, path handling, storage, policy and release authenticity. Never bypass tamper protection, security products, GPO, Secure Boot, signing or HVCI. Administrators can stop/uninstall supported components. No stealth, unauthorized persistence or anti-uninstall.

M0 is read-only: no privilege escalation by the program, no configuration changes, no writes to the Security log. All unsafe is limited to Windows API boundary, with RAII and documented contracts. Audit dependencies and supply chain before release. CI uses read-only token and pinned actions, no secrets on untrusted PRs. Required checks established only after stable successful names. Preserve ruleset; no direct main updates. No signing claims without evidence.

The hosted-only SCM lifecycle fixture must run as LocalService with no added audit rights, use an explicitly created unique owned directory restricted to System, Administrators and LocalService read/execute, and register only the fixed absent test service name for a manual-start lifetime. The CI script verifies identity/path/start mode and stops/deletes the owned service and files. Any unexpected failure is visible. The production/portable build has no SCM fixture command or silent installation; no privilege expansion or IPC is implemented by this candidate.
