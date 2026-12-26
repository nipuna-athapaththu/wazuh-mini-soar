# Threat model and architecture decisions

## Scope and boundaries

Assets: protected management connectivity; endpoint firewall rules; SSH key and pinned host key; Wazuh event provenance; incident/audit ledger; Discord webhook; operator approval.

Trust boundaries: endpoint to Wazuh manager, trusted manager export to engine, local operator filesystem and web console, engine to endpoint via SSH, optional Discord destination.

| STRIDE category | Example threat | Mitigation / residual |
|---|---|---|
| Spoofing | forged agent or alert source | validate fields, allowlist agent, bind to endpoint hostname; manager-side provenance still required |
| Tampering | alter DB or replay alert | stable event identity, transactions, hash-chain verification; privileged actor can recompute chain |
| Repudiation | analyst denies decision | state, actor label, timestamp, audit chain; labels are not authenticated identities |
| Information disclosure | leaked SSH keys or source IPs | offline enrichment, environment-only webhook, no secrets in repo, loopback token; local admin remains trusted |
| Denial of service | repeated alerts, erroneous broad block | deduplication, narrow lab scope, protected addresses, approval; no production bounded-retention/throughput design |
| Elevation of privilege | command injection or unsafe remote action | validated IPv4, incident UUID and interface; fixed encoded PowerShell program; pinned SSH; requires endpoint privilege management |

## ADR-001 — SQLite and Python standard library

Context: 8 GB laptop and home lab. Decision: no additional database or web framework. Consequence: fast onboarding and portable tests, limited scalability and concurrency.

## ADR-002 — Human-controlled response

Context: false positives and management lockouts. Decision: chain of pending, approved, applying, contained, rolling_back, reverted; deny protected sources; require explicit live adapter. Consequence: slower containment but auditable, deliberately constrained actions.

## ADR-003 — Local indicators

Context: external calls can leak telemetry and fail. Decision: local operator-supplied IP note and RFC1918 classification. Consequence: no automatic public reputation score; future enrichment requires an authorized provider and privacy review.

## ADR-004 — Preserve original SSH lab

Context: original design uses an Ubuntu SIEM to control the Windows endpoint. Decision: reuse SSH in optional live mode with pinned keys, a deterministic per-incident firewall rule and explicit target scope. Consequence: requires full lab validation and endpoint permission design.

## ADR-005 — Response uncertainty is a state

Context: firewall command can change endpoint then fail or time out. Decision: save intent before execution and mark uncertain outcome on error. Rollback only a verified owned rule after checking. Consequence: interrupted workers require operator investigation; not a distributed transaction.

## ADR-006 — Dashboard only simulates enforcement

Context: browser token, local account trust, and elevated firewall privileges. Decision: serve loopback-only with a per-process token, Host/Origin checks, no external scripts; real runtime action restricted to explicit CLI. Consequence: dashboard is a single-operator learning interface.
