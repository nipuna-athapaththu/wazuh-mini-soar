#!/usr/bin/env python3
import argparse
import csv
import ipaddress
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from urllib.request import Request, urlopen

LOG_FILE = "/var/ossec/logs/active-responses.log"
INCIDENT_CSV = "/var/ossec/logs/soar-incidents.csv"
ENV_FILE = "/etc/wazuh-soar.env"

MITRE_MAP = {
    "100100": "T1110 - Brute Force",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def log_msg(msg: str) -> None:
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"{utc_now()} [custom-soar] {msg}\n")


def log_incident(
    action: str,
    rule_id: str,
    mitre: str,
    src_ip: str,
    country: str,
    isp: str,
    target_host: str,
    status: str,
    detail: str,
) -> None:
    file_exists = os.path.exists(INCIDENT_CSV)
    with open(INCIDENT_CSV, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if not file_exists:
            writer.writerow(
                [
                    "timestamp_utc",
                    "action",
                    "rule_id",
                    "mitre_technique",
                    "src_ip",
                    "country",
                    "isp",
                    "target_host",
                    "status",
                    "detail",
                ]
            )
        writer.writerow(
            [utc_now(), action, rule_id, mitre, src_ip, country, isp, target_host, status, detail]
        )


def load_env() -> dict:
    env = {}
    if os.path.exists(ENV_FILE):
        with open(ENV_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def is_valid_ipv4(ip_str: str) -> bool:
    try:
        ipaddress.IPv4Address(ip_str)
        return True
    except Exception:
        return False


def enrich_ip(ip_str: str) -> tuple[str, str]:
    try:
        ip_obj = ipaddress.IPv4Address(ip_str)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
            return "Private/Reserved", "Local/Lab Network"
    except Exception:
        return "Unknown", "Unknown"

    try:
        req = Request(
            f"http://ip-api.com/json/{ip_str}?fields=status,country,isp",
            headers={"User-Agent": "Mini-SOAR-Wazuh/2.0"},
        )
        with urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if data.get("status") == "success":
                return data.get("country", "Unknown"), data.get("isp", "Unknown")
    except Exception as exc:
        log_msg(f"Enrichment failed for {ip_str}: {exc}")
    return "Unknown", "Unknown"


def send_discord(webhook_url: str, title: str, fields: list, color: int = 15158332) -> None:
    if not webhook_url:
        log_msg("No DISCORD_WEBHOOK_URL configured; skipping notification.")
        return
    payload = {
        "embeds": [
            {
                "title": title,
                "color": color,
                "fields": fields,
                "footer": {"text": "Mini-SOAR v2.0 | Wazuh Active Response"},
                "timestamp": utc_now(),
            }
        ]
    }
    data = json.dumps(payload).encode("utf-8")
    req = Request(
        webhook_url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "Mini-SOAR-Wazuh/2.0",
        },
        method="POST",
    )
    with urlopen(req, timeout=10) as resp:
        log_msg(f"Discord response status: {resp.status}")


def run_windows_ps(target_ip: str, ssh_user: str, ps_cmd: str) -> tuple[bool, str]:
    cmd = [
        "ssh",
        "-i",
        "/root/.ssh/id_ed25519",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "ConnectTimeout=5",
        f"{ssh_user}@{target_ip}",
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        ps_cmd,
    ]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if res.returncode == 0:
            return True, res.stdout.strip()
        return False, (res.stderr or res.stdout).strip()
    except Exception as exc:
        return False, str(exc)


def block_on_windows(target_ip: str, ssh_user: str, attacker_ip: str) -> tuple[bool, str]:
    rule_name = f"MiniSOAR_Block_{attacker_ip.replace('.', '_')}"
    ps_cmd = (
        f"$existing = Get-NetFirewallRule -DisplayName '{rule_name}' -ErrorAction SilentlyContinue; "
        f"if (-not $existing) {{ "
        f"New-NetFirewallRule -DisplayName '{rule_name}' -Direction Inbound "
        f"-RemoteAddress '{attacker_ip}' -Action Block -Profile Any -ErrorAction Stop > $null }}; "
        f"Write-Output 'BLOCKED:{attacker_ip} on Windows ({target_ip})'"
    )
    return run_windows_ps(target_ip, ssh_user, ps_cmd)


def unblock_on_windows(target_ip: str, ssh_user: str, ip_str: str) -> tuple[bool, str]:
    rule_name = f"MiniSOAR_Block_{ip_str.replace('.', '_')}"
    ps_cmd = (
        f"Remove-NetFirewallRule -DisplayName '{rule_name}' -ErrorAction SilentlyContinue; "
        f"Write-Output 'UNBLOCKED:{ip_str} on Windows ({target_ip})'"
    )
    return run_windows_ps(target_ip, ssh_user, ps_cmd)


def main() -> int:
    parser = argparse.ArgumentParser(description="Mini-SOAR Wazuh Active Response")
    parser.add_argument("--unblock", metavar="IP", help="Manually unblock an IP on Windows Firewall")
    args, _ = parser.parse_known_args()

    env = load_env()
    webhook_url = env.get("DISCORD_WEBHOOK_URL", "")
    target_ip = env.get("WINDOWS_TARGET_IP", "192.168.56.102")
    ssh_user = env.get("WINDOWS_SSH_USER", "NSD")
    allowlist = {ip.strip() for ip in env.get("ALLOWLIST_IPS", "").split(",") if ip.strip()}

    # --- Manual Analyst Unblock Mode ---
    if args.unblock:
        ip_str = args.unblock.strip()
        if not is_valid_ipv4(ip_str):
            print(f"Invalid IPv4 address: {ip_str}", file=sys.stderr)
            return 1

        ok, detail = unblock_on_windows(target_ip, ssh_user, ip_str)
        log_msg(f"Manual unblock ip={ip_str} ok={ok} detail={detail}")
        log_incident("MANUAL_UNBLOCK", "N/A", "N/A", ip_str, "N/A", "N/A", target_ip, "SUCCESS" if ok else "FAILED", detail)
        send_discord(
            webhook_url,
            "Mini-SOAR: Analyst Unblocked IP" if ok else "Mini-SOAR: Unblock Failed",
            [
                {"name": "Unblocked IP", "value": ip_str, "inline": True},
                {"name": "Target Host", "value": target_ip, "inline": True},
                {"name": "Action", "value": "Manual Analyst Review", "inline": False},
                {"name": "Result", "value": detail[:300], "inline": False},
            ],
            color=3447003 if ok else 15158332,
        )
        print(detail)
        return 0 if ok else 1

    # --- Standard Wazuh Active Response Mode ---
    raw_input = sys.stdin.read().strip()
    if not raw_input:
        log_msg("Empty stdin received.")
        return 0

    try:
        payload = json.loads(raw_input)
    except json.JSONDecodeError as exc:
        log_msg(f"Invalid JSON input: {exc}")
        return 0

    parameters = payload.get("parameters", {})
    alert = parameters.get("alert", {})
    rule = alert.get("rule", {})
    rule_id = str(rule.get("id", "unknown"))
    rule_desc = rule.get("description", "Security Alert")
    mitre_tech = MITRE_MAP.get(rule_id, "Unmapped")
    agent_name = alert.get("agent", {}).get("name", "unknown")

    win_data = alert.get("data", {}).get("win", {}).get("eventdata", {})
    src_ip = (
        win_data.get("ipAddress")
        or alert.get("data", {}).get("srcip")
        or parameters.get("alert", {}).get("data", {}).get("srcip", "")
    ).strip()

    log_msg(f"Triggered rule={rule_id} mitre={mitre_tech} agent={agent_name} src_ip={src_ip}")

    if not is_valid_ipv4(src_ip):
        log_msg(f"Invalid or missing IPv4 '{src_ip}'; skipping block.")
        return 0

    country, isp = enrich_ip(src_ip)

    if src_ip in allowlist:
        log_msg(f"IP '{src_ip}' is in ALLOWLIST; skipping block.")
        log_incident("SKIP_ALLOWLIST", rule_id, mitre_tech, src_ip, country, isp, target_ip, "SKIPPED", "Allowlisted")
        send_discord(
            webhook_url,
            "Mini-SOAR: Allowlisted Source Skipped",
            [
                {"name": "Rule ID", "value": rule_id, "inline": True},
                {"name": "MITRE ATT&CK", "value": mitre_tech, "inline": True},
                {"name": "Source IP", "value": src_ip, "inline": True},
                {"name": "Action", "value": "Skipped (Allowlisted)", "inline": False},
            ],
            color=16776960,
        )
        return 0

    ok, detail = block_on_windows(target_ip, ssh_user, src_ip)
    log_msg(f"Windows firewall action ok={ok} detail={detail}")
    log_incident("AUTO_BLOCK", rule_id, mitre_tech, src_ip, country, isp, f"{agent_name} ({target_ip})", "SUCCESS" if ok else "FAILED", detail)

    send_discord(
        webhook_url,
        "Mini-SOAR: Brute-Force Blocked" if ok else "Mini-SOAR: Firewall Block Failed",
        [
            {"name": "Rule ID", "value": rule_id, "inline": True},
            {"name": "MITRE ATT&CK", "value": mitre_tech, "inline": True},
            {"name": "Source IP", "value": src_ip, "inline": True},
            {"name": "Threat Intel (Geo / ISP)", "value": f"{country} | {isp}", "inline": False},
            {"name": "Target Host", "value": f"{agent_name} ({target_ip})", "inline": True},
            {"name": "Rule Description", "value": rule_desc[:200], "inline": False},
            {"name": "Enforcement Result", "value": detail[:300], "inline": False},
        ],
        color=3066993 if ok else 15158332,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
vboxuser@UbuntuServer:~$
