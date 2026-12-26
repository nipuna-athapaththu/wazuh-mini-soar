> [!IMPORTANT]
> **Mini-SOAR v3 upgrade** — See [v3/README.md](v3/README.md) and [UPGRADE-V3.md](UPGRADE-V3.md) for the analyst-controlled implementation, reproducible simulation and testing instructions. The original lab documentation below is historical. Its original stdin test can modify a live firewall. Follow the v3 migration runbook before any live response.

# 🛡️ Mini-SOAR Lab: Automated Threat Detection, Enrichment & Endpoint Containment

![Wazuh](https://img.shields.io/badge/SIEM-Wazuh-005571?style=for-the-badge&logo=wazuh&logoColor=white)
![Python](https://img.shields.io/badge/Automation-Python_3-3776AB?style=for-the-badge&logo=python&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-T1110_Brute_Force-red?style=for-the-badge)
![Blue Team](https://img.shields.io/badge/Focus-SOC_%2F_Blue_Team-blue?style=for-the-badge)

An end-to-end **Security Orchestration, Automation, and Response (SOAR)** lab built from scratch using **Wazuh SIEM**, **Python**, **Win32-OpenSSH**, **Windows Defender Firewall**, and **Discord Webhooks**.

This project demonstrates a complete Blue Team incident response lifecycle: detecting brute-force authentication attacks in real time, enriching attacker indicators with threat intelligence, isolating the malicious IP at the Windows endpoint firewall over passwordless SSH, and maintaining a structured audit trail with analyst-controlled recovery.

---

## 📋 Table of Contents
1. [Overview & Lab Architecture](#-overview--lab-architecture)
2. [Lab Environment & Tech Stack](#-lab-environment--tech-stack)
3. [Key SOAR Capabilities](#-key-soar-capabilities)
4. [Repository Structure](#-repository-structure)
5. [Step-by-Step Deployment & Setup](#-step-by-step-deployment--setup)
6. [Attack Simulation, Testing & Analyst Operations](#-attack-simulation-testing--analyst-operations)
7. [Engineering Challenges & Troubleshooting Fixes](#-engineering-challenges--troubleshooting-fixes)
8. [Screenshots & Demo](#-screenshots--demo)
9. [Future Enhancements](#-future-enhancements)

---

## 🏗️ Overview & Lab Architecture

```text
[ Attacker Node: Kali Linux (WSL2) ]
        │
        │  1. Brute-Force / Failed Logon Attempts (Hydra / SSH)
        ▼
[ Target Endpoint: Windows 10 (192.168.56.102) ]
   ├── Windows Security Event Log (Event ID 4625 -> Wazuh Rule 60122)
   ├── Wazuh Agent (Forwards logs to Wazuh Manager)
   └── Win32-OpenSSH Server + Windows Defender Firewall
        │
        │  2. Real-time Log Forwarding
        ▼
[ SIEM & SOAR Server: Ubuntu Server (10.0.2.15) ]
   ├── Wazuh Manager (Correlates 5+ failures in 60s -> Rule 100100 | MITRE T1110)
   └── Custom SOAR Engine (/var/ossec/integrations/custom-soar.py)
        ├── 3. Threat Intel Enrichment (ip-api.com -> Country & ISP)
        ├── 4. Automated Containment (Passwordless SSH -> New-NetFirewallRule)
        ├── 5. Real-Time Alerting (Discord Webhook Embeds)
        └── 6. Structured Incident Ledger (/var/ossec/logs/soar-incidents.csv)
```

---

## 💻 Lab Environment & Tech Stack

| Component | Role | OS / Tooling | Network / IP |
| :--- | :--- | :--- | :--- |
| **Attacker Machine** | Brute-force simulation | Kali Linux (WSL2) + Hydra | Host / WSL Network |
| **Target Endpoint** | Monitored Windows host & firewall enforcement | Windows 10, Wazuh Agent, Win32-OpenSSH | `192.168.56.102` (Host-Only + NAT) |
| **SIEM & SOAR Server** | Log correlation, orchestration & alerting | Ubuntu Server, Wazuh Manager, Python 3 | `10.0.2.15` (NAT + Host-Only) |
| **Threat Intel API** | IP geolocation & ISP enrichment | `ip-api.com` (Python `urllib`) | External HTTP/HTTPS |
| **Alerting Channel** | Real-time SOC notifications & audit alerts | Discord Webhooks | External HTTPS |

---

## ✨ Key SOAR Capabilities

- **Automated Brute-Force Correlation (`Rule 100100`):** Correlates repeated Windows failed logon events (`Event ID 4625` / `Rule 60122`) from the same source IP within 60 seconds and maps alerts to **MITRE ATT&CK (`T1110 - Brute Force`)**.
- **Threat Intelligence Enrichment:** Queries `ip-api.com` prior to alerting to append Geolocation (Country) and ISP details (safely identifying private/RFC1918 lab IPs as `Private/Reserved`).
- **Automated Endpoint Containment:** Connects to the Windows 10 host via passwordless `ed25519` SSH and dynamically creates an inbound block rule (`MiniSOAR_Block_<IP>`) in Windows Defender Firewall.
- **Analyst-Controlled Manual Unblock (`--unblock <IP>`):** Avoids risky auto-unblocking (which allows attackers to resume attacks after a timer expires). Instead, SOC analysts can review false positives and run a single CLI command to remove the firewall rule and send a blue audit notification to Discord.
- **Structured Incident Audit Ledger:** Logs every `AUTO_BLOCK`, `MANUAL_UNBLOCK`, and `SKIP_ALLOWLIST` action with UTC timestamps, MITRE IDs, and enforcement status to `/var/ossec/logs/soar-incidents.csv`.
- **Allowlist Protection:** Prevents accidental lockout of trusted management or SIEM IPs (`ALLOWLIST_IPS`).

---

## 📂 Repository Structure

```text
wazuh-mini-soar/
├── README.md                     # Full documentation, architecture & troubleshooting
├── .gitignore                    # Excludes secrets, private keys & cache files
├── .env.example                  # Template for environment variables
├── scripts/
│   └── custom-soar.py            # Upgraded Python SOAR active response engine
├── config/
│   ├── local_rules.xml           # Custom Wazuh correlation rule (100100)
│   └── ossec-active-response.xml # Wazuh Manager active-response configuration
└└── screenshots/
    ├── MAIN.png                                 # 4-panel end-to-end Mini-SOAR live overview
    ├── 01-wazuh-agent-active.png                # Wazuh dashboard showing active Windows 10 agent
    ├── 02-windows-baseline.png                  # Clean Windows 10 baseline (sshd, WazuhSvc, no block rules)
    ├── 03-siem-soar-config.png                  # Custom Rule 100100, allowlist & SOAR script config
    ├── 04-kali-bruteforce-attack.png            # Kali Linux SMB brute-force simulation & containment timeout
    ├── 05-wazuh-dashboard-alert.png             # Wazuh Threat Hunting alert (Rule 100100, Level 10, T1110)
    ├── 05-wazuh-dashboard-with-bruteforce.png   # Side-by-side live attack & real-time SIEM detection
    ├── 06-windows-firewall-blocked.png          # Automated Windows Defender Firewall inbound block rule
    ├── 07-discord-auto-block.png                # Real-time Discord SOC notification (Auto-Block)
    ├── 08-discord-block-unblock.png             # Full Discord lifecycle: Auto-Block & Analyst Manual Unblock
    └── 09-csv-incident-ledger.png               # Structured CSV incident audit ledger & execution log
```

---

## 🚀 Step-by-Step Deployment & Setup

### 1. Network Architecture (VirtualBox)
Configure both the **Ubuntu Server** and **Windows 10** VMs with dual network adapters:
- **Adapter 1 (NAT):** Provides internet access for Wazuh packages, Discord Webhooks, and Threat Intelligence API lookups.
- **Adapter 2 (Host-Only):** Provides isolated, static internal communication between the SIEM/SOAR server (`10.0.2.15`) and Windows endpoint (`192.168.56.102`).

---

### 2. Windows 10 Endpoint Configuration (`192.168.56.102`)

Run the following steps in an **Administrator PowerShell** session on Windows 10:

1. **Install Wazuh Agent:** Install the Windows Wazuh Agent and enroll it with the Ubuntu Wazuh Manager (`10.0.2.15`).
2. **Enable Failed Logon Auditing (Event ID `4625`):**
   ```powershell
   auditpol /set /subcategory:"Logon" /failure:enable
   ```
3. **Install & Configure Win32-OpenSSH Server (`sshd`):**
   ```powershell
   Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
   Start-Service sshd
   Set-Service -Name sshd -StartupType 'Automatic'
   New-NetFirewallRule -Name sshd -DisplayName 'OpenSSH Server (sshd)' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22
   ```
4. **Configure Passwordless SSH Key Authentication:**
   - Generate an `ed25519` keypair on Ubuntu (`sudo ssh-keygen -t ed25519`) and copy `/root/.ssh/id_ed25519.pub` into `C:\ProgramData\ssh\administrators_authorized_keys` on Windows 10.
   - Enforce strict Windows ACL permissions required by OpenSSH for admin accounts:
     ```powershell
     icacls.exe "C:\ProgramData\ssh\administrators_authorized_keys" /inheritance:r /grant "Administrators:F" /grant "SYSTEM:F"
     ```

---

### 3. Ubuntu Wazuh Manager & SOAR Engine (`10.0.2.15`)

1. **Add Custom Correlation Rule (`100100`):**
   Add `config/local_rules.xml` to `/var/ossec/etc/rules/local_rules.xml`.
2. **Configure Active Response:**
   Add the `<command>` and `<active-response>` blocks from `config/ossec-active-response.xml` into `/var/ossec/etc/ossec.conf`.
3. **Configure Environment Secrets (`/etc/wazuh-soar.env`):**
   ```bash
   sudo tee /etc/wazuh-soar.env > /dev/null <<'EOF'
   DISCORD_WEBHOOK_URL="[https://discord.com/api/webhooks/YOUR_WEBHOOK_URL](https://discord.com/api/webhooks/YOUR_WEBHOOK_URL)"
   WINDOWS_TARGET_IP="192.168.56.102"
   WINDOWS_SSH_USER="NSD"
   ALLOWLIST_IPS="127.0.0.1,10.0.2.15"
   EOF
   sudo chmod 600 /etc/wazuh-soar.env
   ```
4. **Deploy `custom-soar.py` & Restart Wazuh:**
   ```bash
   sudo cp scripts/custom-soar.py /var/ossec/integrations/custom-soar.py
   sudo chmod 750 /var/ossec/integrations/custom-soar.py
   sudo chown root:wazuh /var/ossec/integrations/custom-soar.py
   sudo python3 -m py_compile /var/ossec/integrations/custom-soar.py
   sudo systemctl restart wazuh-manager
   ```

---

## 🧪 Attack Simulation, Testing & Analyst Operations

### 1. End-to-End Dry-Run Test (Ubuntu)
Simulate a Wazuh Rule `100100` alert payload to verify firewall containment, Discord alerting, and CSV logging:
```bash
echo '{"parameters":{"alert":{"rule":{"id":"100100","description":"Windows Brute-Force Attack Detected"},"agent":{"name":"DESKTOP-9GT14O5"},"data":{"win":{"eventdata":{"ipAddress":"198.51.100.55"}}}}}}' | sudo /var/ossec/integrations/custom-soar.py
sudo tail -n 5 /var/ossec/logs/active-responses.log
```

### 2. Live Brute-Force Attack Simulation (Kali WSL)
Launch a credential brute-force attack against the Windows 10 target:
```bash
hydra -l NSD -P /usr/share/wordlists/rockyou.txt ssh://192.168.56.102 -t 4
```

### 3. Verify Containment on Windows 10
Confirm the dynamic inbound block rule was created on Windows Defender Firewall:
```powershell
Get-NetFirewallRule -DisplayName "MiniSOAR_Block_*"
```

### 4. Analyst Manual Unblock & Audit Log Review (Ubuntu)
After analyst investigation, safely remove the firewall block and review the structured incident ledger:
```bash
sudo /var/ossec/integrations/custom-soar.py --unblock 198.51.100.55
sudo cat /var/ossec/logs/soar-incidents.csv
```

---

## 🛠️ Engineering Challenges & Troubleshooting Fixes

Building an automated cross-OS defense pipeline required diagnosing and resolving several real-world infrastructure and scripting issues:

1. **Missing Windows Failed Logon Telemetry (`Event ID 4625`):**
   - *Issue:* Initial brute-force attempts were not generating Wazuh alerts because Windows 10 failed logon auditing was disabled by default.
   - *Fix:* Enabled failure auditing via `auditpol /set /subcategory:"Logon" /failure:enable`, allowing Wazuh Rule `60122` and custom Rule `100100` to correlate attacks.
2. **Dual-Adapter VirtualBox Routing:**
   - *Issue:* Isolated Host-Only VMs lacked internet access for Discord Webhooks and Threat Intelligence enrichment.
   - *Fix:* Configured separate NAT and Host-Only adapters on both VMs so internal SSH/SIEM traffic stayed isolated while outbound API alerts worked reliably.
3. **Win32-OpenSSH Administrator Key Permissions:**
   - *Issue:* Passwordless SSH failed for local administrator accounts because Windows OpenSSH ignores standard user `~/.ssh/authorized_keys` for admins.
   - *Fix:* Stored the public key in `C:\ProgramData\ssh\administrators_authorized_keys` and applied strict `SYSTEM` + `Administrators`-only ACLs using `icacls.exe`.
4. **PowerShell Execution Policy Restrictions:**
   - *Issue:* Remote PowerShell calls over SSH risked being blocked by default script execution policies.
   - *Fix:* Invoked PowerShell cleanly using `powershell -NoProfile -NonInteractive -Command`.
5. **SSH-to-PowerShell Pipe Escaping Bug (`Out-Null`):**
   - *Issue:* Passing `| Out-Null` inside the SSH command string caused Windows `cmd.exe` to misinterpret the pipe character and fail with `'Out-Null' is not recognized as an internal or external command`.
   - *Fix:* Replaced `| Out-Null` with PowerShell stream redirection (`> $null`), achieving reliable `ok=True` firewall rule creation.

---

## 📸 Screenshots & Demo

<img width="1916" height="1032" alt="MAIN" src="https://github.com/user-attachments/assets/f34f31e1-6a30-46f4-a693-7289ce6c417c" />


<img width="1672" height="941" alt="Mini-SOAR Lab Architecture Diagram" src="https://github.com/user-attachments/assets/63ccadd2-d257-471d-bda2-8c565088f84b" />


<img width="1672" height="941" alt="SOC   SOAR Implementation Lifecycle" src="https://github.com/user-attachments/assets/a20574ae-2652-4435-9f19-da574ab8c6f1" />

### 📂 Additional Proof Screenshots
All step-by-step live execution captures are available in the [`screenshots/`](./screenshots/) directory:

- [Wazuh Active Agent Status](./screenshots/01-wazuh-agent-active.png)
- [Clean Windows 10 Baseline](./screenshots/02-windows-baseline.png)
- [SIEM Rule 100100 & SOAR Config](./screenshots/03-siem-soar-config.png)
- [Kali SMB Brute-Force Attack](./screenshots/04-kali-bruteforce-attack.png)
- [Wazuh Dashboard Alert (Rule 100100 / T1110)](./screenshots/05-wazuh-dashboard-alert.png)
- [Side-by-Side Live Attack & SIEM Detection](./screenshots/05-wazuh-dashboard-with-bruteforce.png)
- [Windows Defender Firewall Auto-Block Rule](./screenshots/06-windows-firewall-blocked.png)
- [Discord Auto-Block Alert](./screenshots/07-discord-auto-block.png)
- [Discord Auto-Block & Analyst Manual Unblock](./screenshots/08-discord-block-unblock.png)
- [Structured CSV Incident Audit Ledger](./screenshots/09-csv-incident-ledger.png)

---

## 🔮 Future Enhancements
- Integrate **AbuseIPDB** or **VirusTotal** reputation scoring to automatically adjust response severity based on threat confidence scores.
- Expand Wazuh correlation rules to cover additional MITRE ATT&CK techniques such as **Suspicious PowerShell Execution (`T1059.001`)** and **Local Account Creation (`T1136.001`)**.
- Add interactive Discord bot buttons for one-click SOC analyst approval/unblock workflows.

---

## ⚠️ Disclaimer
This project was developed in an isolated virtual lab environment strictly for educational and defensive cybersecurity research purposes.
