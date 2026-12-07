# Threat model

Assets: event metadata, identity attribution, policies, sensor health, service privileges and credentials for optional integrations. Boundaries: OS telemetry → parser → normalizer; ordinary user/session → service IPC; service → protected storage; explicit exports/integrations.

Threats: malformed/burst events, spoofed identifiers, PID reuse, missing auditing, log clearing, stale evidence, confused deputy, cross-user access, malicious configuration, supply-chain and update compromise. Mitigate with strict bounded parsing, validated provenance, independent coverage state, identity revalidation, scoped authorization, ACLs, bounded queues and verified artifacts. A local admin/kernel adversary can impair visibility; no tamper-proof guarantee.

M0: read-only local queries and numeric output; no service, IPC, response, persistence or network. Remaining threats include unavailable auditing, event log rollover, snapshot truncation, parse failure, unknown provenance and inaccessible log. Do not interpret absence of evidence as security.
