# Lab runbook

## 0. Preserve and isolate the original lab

Keep your current GitHub main branch and screenshots. Use a separate development branch. Take a Windows VM snapshot before actual enforcement. Keep management console access through VirtualBox. Use one Windows endpoint, one Wazuh manager and one synthetic/authorized source, on a host-only network. The original 192.168.56.102 endpoint is used as an example. Obtain the manager's actual host-only IP and interface labels from the VMs; do not assume NAT addresses are reachable between guests.

Before live migration, inspect the existing Wazuh manager active-response configuration. In a planned change window, back up /var/ossec/etc/ossec.conf and remove/disable only the legacy mini-soar-block active-response entry, validate and restart the Wazuh manager according to your installed version. Keep detection rule 100100 intact. Do not copy the old custom-soar.py into a new active-response position. Already-created legacy MiniSOAR_Block_* rules require separate manual review; v3 rollback only removes its own incident rule.

## 1. Test without Wazuh

From v3: run the README tests, demo and dashboard. Test an allowlisted incident and confirm there is no approve button. Complete one simulated approval/apply/rollback and verify audit.

## 2. Connect a trusted Wazuh event source

On Ubuntu, as a dedicated lab operator with read-only access to the manager's alert export (do not make the whole log directory world-readable), ingest a lab export:

```bash
cd /path/to/wazuh-mini-soar/v3
cp policy.example.json policy.local.json
python3 -m mini_soar --db lab.db --policy policy.local.json ingest /path/to/lab-alerts.jsonl
python3 -m mini_soar --db lab.db --policy policy.local.json status
```

Accepted JSON fields: alert timestamp with timezone, agent.id, Wazuh alert id if available, rule.id and rule.level (for 100100), data.win.system.eventID (4625), and data.win.eventdata.ipAddress. Rule 100100 may use data.srcip as fallback. Inspect an actual alert from your manager and verify its exact fields and timestamp. If different, adjust the parser with a sanitized fixture and test before connecting real response. The importer also recognizes Wazuh-style command=add envelopes containing parameters.alert; it is not a complete Active Response protocol client.

For an isolated manager-side supervised stream, use a read-only file permission grant for the operator and run:

```bash
tail -n 0 -F /var/ossec/logs/alerts/alerts.json | python3 -m mini_soar --db lab.db --policy policy.local.json ingest -
```

The importer commits each event. Counts print when stdin closes. This is a demonstration stream, not a durable log shipper. Rotation, missed intervals, malformed records and permission errors must be monitored. Replay a trusted export to recover from an interruption; duplicates are suppressed where IDs are stable.

The local dashboard can display a lab database too, but its actions remain simulation only. For actual response, use a separate untouched lab DB and the explicit CLI. Never approve a live response from the demo DB.

## 3. Configure actual containment only inside the authorized lab

Edit policy.local.json. Set allowed_agents to real agent IDs, lab_networks to the actual isolated IPv4 subnet(s), and protected_networks to all endpoints, management, gateways, SIEM and jump-host addresses. Specify live.agent, live.hostname (Windows COMPUTERNAME), and live.interface (the exact Windows host-only interface alias). Verify the source IP is the authorized lab system, the alert refers to SSH on port 22, and the administrator has console access before approval. Test on a disposable VM first. Live operations require recent alerts and use only scoped inbound TCP/22 blocking on the lab interface.

For the Ubuntu manager SSH path, use a dedicated restricted account and authorized key where possible, with only firewall permissions needed by the lab. Establish and verify the SSH server key fingerprint via the Windows VM console, populate a separate known_hosts file with that verified key, and restrict private-key file permissions. Do not use unattended trust-on-first-use or disable host key checking.

```bash
export SOAR_SSH_HOST=192.168.56.102
export SOAR_SSH_USER=YOUR_LAB_ACCOUNT
export SOAR_SSH_KEY=/path/to/dedicated_lab_key
export SOAR_SSH_KNOWN_HOSTS=/path/to/verified_known_hosts

python3 -m mini_soar --db lab.db --policy policy.local.json status
# Replace INCIDENT_ID with an approved analyst-reviewed alert ID.
python3 -m mini_soar --db lab.db --policy policy.local.json action approve INCIDENT_ID --actor analyst --mode windows-ssh --confirm-live
python3 -m mini_soar --db lab.db --policy policy.local.json action apply INCIDENT_ID --actor analyst --mode windows-ssh --confirm-live
```

For local enforcement on the isolated Windows endpoint use --mode windows-local instead, with a locally accessible trusted alert export and explicit policy matching that endpoint. Do not run the dashboard elevated.

From the Windows VM console check only the exact rule, replacing INCIDENT_ID. Validate direction, remote address, interface and TCP local port. Check that unrelated management paths still work.

```powershell
Get-NetFirewallRule -Name "MiniSOAR-INCIDENT_ID"
Get-NetFirewallRule -Name "MiniSOAR-INCIDENT_ID" | Get-NetFirewallAddressFilter
Get-NetFirewallRule -Name "MiniSOAR-INCIDENT_ID" | Get-NetFirewallPortFilter
Get-NetFirewallRule -Name "MiniSOAR-INCIDENT_ID" | Get-NetFirewallInterfaceFilter
```

Rollback via the same configured adapter and endpoint:

```bash
python3 -m mini_soar --db lab.db --policy policy.local.json action rollback INCIDENT_ID --actor analyst --mode windows-ssh --confirm-live
python3 -m mini_soar --db lab.db --policy policy.local.json verify-audit
```

If an operation times out or reports response_error, its outcome is uncertain. Inspect the named rule at the console and perform rollback via the same adapter. If state remains applying/rolling_back after a process interruption, verify the original worker is stopped before recording recover with --confirm-worker-stopped, then rollback. Never remove all firewall rules.

## 4. Optional alert notification

Use a private, lab-only Discord channel. Set SOAR_DISCORD_WEBHOOK in your process environment without committing or printing it. Review that incident data may leave the lab. The following sends one incident summary only with explicit consent:

```bash
python3 -m mini_soar --db lab.db --policy policy.local.json notify INCIDENT_ID --confirm-send
```

No online threat intelligence lookup is performed. Rotate previously exposed webhook credentials and SSH keys. Clear the environment variable when finished.
