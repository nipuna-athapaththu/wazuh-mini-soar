# Validation and portfolio interview guide

## Verified automated results (2026-12-26)

- Python 3.11.9, Windows test environment.
- 26 automated tests passed in one run, including authenticated dashboard HTTP workflow, missing token, missing Origin, correlation, late events, duplicate suppression, scope denial, response mode binding, mock SSH and firewall command generation, and audit tamper checks.
- JavaScript syntax check passed with Node.
- A fresh demo produced 19 events, 4 incidents, 2 pending and 2 denied. The two denied incidents corresponded to a protected IP and unknown agent. Benign below-threshold control produced no incident.
- Actual Wazuh manager, SSH endpoint, Windows firewall and external webhook were not exercised. Firewall and SSH behavior in unit tests is mocked. No real firewall or Discord change was claimed.
- CI workflow provided for Windows and Linux. It has not run on GitHub yet.

## Recommended real lab acceptance tests

| ID | Scenario | Expected observation |
|---|---|---|
| A1 | 4 distinct failed logons from an authorized synthetic source inside 60s | No raw-event incident |
| A2 | Fifth failed logon in window | One pending incident |
| A3 | Duplicate Wazuh ID replay | Event count unchanged |
| A4 | Protected management source | Policy denied; no enforcement |
| A5 | Different source or endpoint | Independent count |
| A6 | Analyst approval/apply in demo | Only simulated state transition |
| A7 | Actual Windows/SSH lab apply after verified approval | Exactly one scoped rule, intended SSH source blocked, other management unaffected |
| A8 | Actual rollback of owned rule | Named rule absent; intended connectivity restored |
| A9 | Interrupted/failed response | Visible uncertainty; inspect and recover/rollback |
| A10 | Discord opt-in test | Reviewed summary arrives in lab-only channel |
| A11 | Wazuh live end-to-end test | Actual alert fields parsed and correlated; capture timestamps and screenshots |
| A12 | Audit hash change in test-only DB | Verification fails |

Record run date, VM/network setup, timestamps (UTC), relevant sanitized logs, expected vs actual, and evidence. Do not publish real hostnames, credentials, private keys or webhook URLs. Do not claim performance numbers until measured.

## Interview explanation

**60-second pitch:** I implemented a Wazuh-to-Python security automation lab for repeated Windows authentication failures. I extended incident handling with deduplication, per-endpoint correlation, risk context, an allowlisted response policy, analyst approval, a SQLite audit trail and reversible containment. The demo reproduces the logic without touching a firewall. The live adapter is limited to the configured lab endpoint and SSH service, with pinned host keys.

**Why SOAR?** It reduces repetitive manual work while keeping high-impact response under analyst control.

**Why source and endpoint separately?** A shared source may contact multiple machines; cross-target grouping could produce false incidents or contain the wrong endpoint.

**What about false positives?** Keep failed logons as indicators, correlate over time, protect critical addresses, and require human review.

**What would you improve?** Signed or externally anchored audit records, authenticated ingestion, real endpoint integration tests, SIEM transport hardening, external threat intelligence with privacy review, RBAC, retention and benchmark metrics.

**CV bullet after you personally reproduce the demo:** Extended a Wazuh Mini-SOAR lab with Python-based Windows Event 4625 correlation, SQLite incident auditing, analyst approval, scoped containment and rollback, and automated regression tests.

Use your own screenshots and describe the validation level accurately in an interview.
