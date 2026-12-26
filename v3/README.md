# Mini-SOAR v3 · Analyst-Governed Incident Response

A lightweight extension to [wazuh-mini-soar](https://github.com/nipuna-athapaththu/wazuh-mini-soar), designed for a Windows/Ubuntu home lab and a cybersecurity internship portfolio. Existing screenshots and the original lab remain intact.

## What the upgrade demonstrates

- Parse Windows failed logon Event ID 4625 and high-severity Wazuh correlation rule 100100; associate detection with MITRE ATT&CK T1110.
- Correlate five distinct failure alerts within 60 seconds per agent and normalized source IP. Accept a high-level Wazuh correlation as an independent detection, without adding it to the raw failure count.
- Record events and incidents in SQLite; suppress repeated alert IDs and consolidate active incident updates.
- Enrich with an operator-supplied offline indicator list and classify RFC1918 addresses. This is local context, not a public reputation verdict.
- Enforce narrow lab network and endpoint allowlists, protect management IPs, and require explicit analyst approval before applying a response.
- Show incident, approval, simulation, rollback and audit states in a local web console.
- Optionally enforce a narrowly scoped inbound TCP/22 rule on the approved Windows lab endpoint, using local PowerShell or the existing SSH architecture with pinned host keys.
- Optionally send one reviewed Discord notification using an HTTPS webhook. No webhook is contacted by default.
- Verify the append-ordered audit hash chain and recover interrupted response state.

## Architecture

```mermaid
flowchart TD
    W["Windows security log / Event 4625"] --> Z["Wazuh manager / 100100"]
    Z --> I["JSON or JSONL ingestion"]
    I --> C["Validation, deduplication, correlation"]
    C --> S[("SQLite incident + audit ledger")]
    S --> P["Response policy + analyst approval"]
    P --> D["Local dashboard / simulation"]
    P --> L["Explicit live CLI"]
    L --> F["Windows firewall / TCP 22"]
    F --> R["Rollback owned rule"]
    S --> N["Optional reviewed Discord notification"]
```

## Quick start (Python 3.11+, no third-party packages)

Run these commands **inside the v3 directory**:

```powershell
python -m unittest discover -s tests -v
python -m mini_soar --db demo.db demo
python -m mini_soar --db demo.db serve
```

Open http://127.0.0.1:8765/ and paste the one-time process session token displayed in the terminal. No firewall or network changes occur in demo mode.

Expected fresh demo: 19 events, 4 incidents, 2 awaiting approval and 2 policy denied. The three ungrouped events in the normal-control case remain below threshold. Approve a pending incident, apply the simulated response, roll it back, and inspect the timeline. In a second terminal:

```powershell
python -m mini_soar --db demo.db verify-audit
python -m mini_soar --db demo.db status
```

Every demo run adds new timestamped fixtures unless replayed with the same IDs. Start a fresh DB filename for a clean demonstration. Keep demo and actual lab databases separate.

## Actual Wazuh integration

See [Lab runbook](docs/LAB_RUNBOOK.md). Use trusted manager-side exports or a minimal read-only log stream. Do not keep the old automatic block active alongside v3. A dashboard containment is simulated, and real response requires two separate CLI actions on a configured lab endpoint.

## Engineering evidence

- [Repository security review](docs/SECURITY_REVIEW.md)
- [Threat model and design decisions](docs/THREAT_MODEL.md)
- [Validation and interview guide](docs/VALIDATION.md)
- [GitHub migration](../UPGRADE-V3.md)

## Source layout

| Path | Responsibility |
|---|---|
| mini_soar/wazuh.py | Event validation and normalization |
| mini_soar/engine.py | Deduplication, incident lifecycle, SQLite and audit |
| mini_soar/policy.py | Scope and offline indicator context |
| mini_soar/responders.py | Simulation, local Windows and pinned SSH responders |
| mini_soar/notifications.py | Explicit HTTPS Discord summary |
| mini_soar/web.py | Loopback dashboard API |
| mini_soar/static/ | Dashboard |
| tests/ | Unit and HTTP integration tests |
| policy.example.json | Lab policy template |

## Limits

Single-operator educational prototype. No production deployment, RBAC, durable notification queue, identity-backed analyst attribution, high availability, authenticated SIEM transport or automated log rotation/retention. The audit chain detects many edits but is not signed, cannot detect deletion of an unanchored suffix, and is not a compliance ledger. No endpoint changes were exercised during the automated test run; live firewall behavior must be separately validated in an isolated VM. The raw 4625 signal may represent many authentication protocols; the actual TCP/22 containment is intentionally scoped to the original SSH lab and requires human service verification. This is not full host isolation.

## References

- [MITRE ATT&CK T1110](https://attack.mitre.org/techniques/T1110/)
- [Wazuh Windows event collection](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuring-log-collection/configuration.html)
- [Microsoft New-NetFirewallRule](https://learn.microsoft.com/powershell/module/netsecurity/new-netfirewallrule)
- [Microsoft Windows Firewall command-line management](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure-with-command-line)
