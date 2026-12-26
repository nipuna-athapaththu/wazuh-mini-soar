# Security review of original repository

Reviewed default-branch README, scripts/custom-soar.py, config/local_rules.xml, config/ossec-active-response.xml, .env.example and .gitignore via GitHub on 2026-12-26. This is a focused code review, not an assertion that the author's original demonstration is invalid. Source reviewed: custom-soar.py blob 4635b687bbb655a4cd2e2a4cc38ce4d721e6392a.

| Finding | Risk | v3 mitigation |
|---|---|---|
| Automatic block on any valid IPv4 alert reaching custom-soar.py; no strict rule gate in code. | High: unexpected alert payload can disrupt SSH or other services. | Explicit 4625 or high-level 100100 parser, policy gate, separate approval and apply, simulation default. |
| Fixed target IP and agent name used primarily for display. | High: a valid alert from a different endpoint can direct containment toward the wrong host. | Per-agent correlation and explicit single-live-agent hostname/interface mapping. |
| Block rule covers all inbound traffic from source. | High: source may serve critical services or be a management hop. | RFC1918 narrow scope, protected CIDRs, TCP/22 only, lab interface only, local-address and next-hop checks. |
| SSH uses root key path and StrictHostKeyChecking=accept-new. | Medium/high: incorrect initial host identity and excessive credentials can undermine trust. | Dedicated key, strict verified known_hosts, BatchMode, target hostname check; actual least-privilege endpoint delegation remains an operator task. |
| CSV audit ledger and no replay deduplication. | Medium: duplicated alerts and partial response logs complicate analysis. | SQLite transactions, stable IDs, one active incident per agent/source, audit hash chaining. |
| Missing rule ownership verification before removal; unblock ignores missing rule errors. | Medium: misleading status or deletion of an unintended matching display name. | Per-incident rule Name and matching description, direction, action, IP, port/interface verification, check removal. |
| External geolocation HTTP request for public IPs. | Medium: metadata leakage and unauthenticated response. | Offline lab indicators by default; optional HTTPS webhook only on explicit command. |
| Discord failures can raise after firewall change. | Medium: response happened but script exits with notification error. | Notification command separate from containment transaction. |
| README labels stdin test dry-run although script calls real block function. | High: testing can alter a firewall unexpectedly. | Demo DB explicitly disallows live actions. |
| Fetched script contains trailing shell prompt text after main guard. | High operational risk: invalid Python if deployed as fetched. | New modular Python entrypoint, compile check and regression tests. Legacy source is intentionally preserved in the repo; do not execute it until repaired. |
| Manager install path and Active Response protocol may be incompatible with installed Wazuh version. | Medium operational risk. | Document trusted JSONL export bridge, validate against actual manager format before deployment; no claim of complete Active Response protocol support. |

## Residual limitations

- Trust originates in the manager export and the local operator account. A compromised source/manager can inject false alerts.
- Unauthenticated local personnel with filesystem access can change policy, database, logs and the code.
- Policy does not prove that a 4625 event came from SSH; the analyst must verify that separately.
- The audit chain is tamper-evident only against casual modification, without external signing or anchoring.
- Repeated same-IP benign failures can trigger alerts. NAT and shared addresses require human review.
- No production response SLA, retention, distributed workers, multi-tenant access, identity provider, or authenticated input transport.
- Live firewall and notification paths require independent lab validation.
