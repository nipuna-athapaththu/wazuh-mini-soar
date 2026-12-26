"""Contain only the configured lab endpoint's inbound TCP/22 traffic."""
import base64
import ipaddress
import os
import re
import socket
import subprocess
from pathlib import Path


class Simulation:
    mode = "simulation"

    def apply(self, incident, policy):
        return "SIMULATED: no firewall changes"

    def rollback(self, incident, policy):
        return "SIMULATED: no firewall changes"


class WindowsFirewall:
    mode = "windows-local"

    def __init__(self, policy):
        if os.name != "nt" or not all((policy.live_agent, policy.live_hostname, policy.lab_interface)):
            raise ValueError("live mode requires Windows and explicit agent, hostname and interface")
        if socket.gethostname().lower() != policy.live_hostname.lower():
            raise ValueError("configured endpoint hostname does not match this machine")

    def _run(self, incident, policy, remove):
        if incident["agent"] != policy.live_agent:
            raise ValueError("incident belongs to another endpoint")
        if not re.fullmatch(r"[0-9a-f]{32}", incident["id"]):
            raise ValueError("invalid incident ID")
        ip = str(ipaddress.IPv4Address(incident["source"]))
        name = "MiniSOAR-" + incident["id"]
        description = "MiniSOAR lab containment " + incident["id"]
        # Only validated, narrowly typed values are interpolated into this fixed script.
        iface = policy.lab_interface
        if not re.fullmatch(r"[A-Za-z0-9_. -]{1,80}", iface):
            raise ValueError("invalid interface")
        prefix = f"""
$ErrorActionPreference = 'Stop'
$name = '{name}'
$desc = '{description}'
$ip = '{ip}'
$iface = '{iface}'
$rules = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object Name -eq $name)
if ($rules.Count -gt 1) {{ throw 'Ambiguous firewall ownership' }}
if ($rules.Count -eq 1) {{
  $rule = $rules[0]
  $addr = @($rule | Get-NetFirewallAddressFilter).RemoteAddress
  $ports = $rule | Get-NetFirewallPortFilter
  $interfaces = @($rule | Get-NetFirewallInterfaceFilter).InterfaceAlias
  if ($rule.Description -ne $desc -or $rule.Action -ne 'Block' -or $rule.Direction -ne 'Inbound' -or
      @($addr).Count -ne 1 -or $addr -notin @($ip, "$ip/32") -or
      $ports.Protocol -notin @('TCP','6') -or @($ports.LocalPort).Count -ne 1 -or $ports.LocalPort -ne '22' -or
      @($interfaces).Count -ne 1 -or $interfaces -ne $iface) {{ throw 'Rule ownership or scope mismatch' }}
}}
"""
        if remove:
            script = prefix + """
if ($rules.Count -eq 1) { $rules[0] | Remove-NetFirewallRule -Confirm:$false }
if (@(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object Name -eq $name).Count -ne 0) { throw 'Rollback verification failed' }
"""
        else:
            script = prefix + """
if (@(Get-NetIPInterface -AddressFamily IPv4 | Where-Object InterfaceAlias -eq $iface).Count -ne 1) { throw 'Lab interface not found' }
if (@(Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -eq $ip).Count -gt 0) { throw 'Source is a local address' }
if (@(Get-NetRoute -AddressFamily IPv4 | Where-Object NextHop -eq $ip).Count -gt 0) { throw 'Source is a next hop' }
if ($rules.Count -eq 0) {
  New-NetFirewallRule -PolicyStore PersistentStore -Name $name -DisplayName $name -Description $desc -Direction Inbound -Action Block -RemoteAddress $ip -Protocol TCP -LocalPort 22 -InterfaceAlias $iface -Profile Any -Enabled True | Out-Null
}
$verify = @(Get-NetFirewallRule -PolicyStore ActiveStore | Where-Object Name -eq $name)
if ($verify.Count -ne 1 -or $verify[0].Enabled -ne 'True') { throw 'Active rule verification failed' }
"""
        return self._execute(script, name, remove)

    def _execute(self, script, name, remove):
        executable = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        result = subprocess.run([str(executable), "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                                capture_output=True, timeout=35, check=False)
        if result.returncode != 0:
            raise RuntimeError("Firewall command failed. Inspect endpoint using the incident rule name.")
        return f"{'Removed' if remove else 'Verified'} firewall rule {name}"

    def apply(self, incident, policy):
        return self._run(incident, policy, False)

    def rollback(self, incident, policy):
        return self._run(incident, policy, True)


class SSHFirewall(WindowsFirewall):
    """Run the same scoped firewall operation over pinned OpenSSH."""
    mode = "windows-ssh"

    def __init__(self, policy):
        if not all((policy.live_agent, policy.live_hostname, policy.lab_interface)):
            raise ValueError("SSH live mode requires explicit agent, hostname and interface")
        self.host = str(ipaddress.IPv4Address(os.environ["SOAR_SSH_HOST"]))
        if not any(ipaddress.ip_address(self.host) in network for network in policy.lab_networks):
            raise ValueError("SSH endpoint is outside lab network")
        if not any(ipaddress.ip_address(self.host) in network for network in policy.protected_networks):
            raise ValueError("SSH endpoint must be explicitly protected")
        self.user = os.environ["SOAR_SSH_USER"]
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", self.user) or self.user.startswith("-"):
            raise ValueError("invalid SSH user")
        self.key = Path(os.environ["SOAR_SSH_KEY"]).resolve(strict=True)
        self.known_hosts = Path(os.environ["SOAR_SSH_KNOWN_HOSTS"]).resolve(strict=True)
        if not self.key.is_file() or not self.known_hosts.is_file():
            raise ValueError("SSH key and known_hosts must be regular files")
        self.hostname = policy.live_hostname

    def _execute(self, script, name, remove):
        script = ("$ErrorActionPreference = 'Stop'\n"
                  f"if ($env:COMPUTERNAME -ne '{self.hostname}') {{ throw 'Endpoint hostname mismatch' }}\n" + script)
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        cmd = ["ssh", "-F", os.devnull, "-i", str(self.key),
               "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
               "-o", f"UserKnownHostsFile={self.known_hosts}", "-o", "ConnectTimeout=5",
               "-o", "ClearAllForwardings=yes", "-o", "PasswordAuthentication=no",
               f"{self.user}@{self.host}", "powershell.exe", "-NoProfile", "-NonInteractive",
               "-EncodedCommand", encoded]
        result = subprocess.run(cmd, capture_output=True, timeout=45, check=False)
        if result.returncode != 0:
            raise RuntimeError("SSH firewall operation failed; inspect the named endpoint rule")
        return f"{'Removed' if remove else 'Verified'} firewall rule {name} via SSH"
