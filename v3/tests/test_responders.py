import base64
import dataclasses
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mini_soar.policy import Policy
from mini_soar.responders import WindowsFirewall, SSHFirewall

ROOT = Path(__file__).resolve().parents[1]


class ResponderTests(unittest.TestCase):
    def setUp(self):
        self.policy = dataclasses.replace(Policy.load(ROOT / "policy.example.json"), live_agent="001",
                                          live_hostname="WIN-LAB", lab_interface="Ethernet 2")
        self.row = {"id":"a"*32,"source":"192.168.56.50","agent":"001"}

    def test_scoped_local_command(self):
        # No firewall process is started. Capture the fixed PowerShell program.
        adapter = object.__new__(WindowsFirewall)
        with patch.object(adapter,"_execute",return_value="verified") as execute:
            self.assertEqual(adapter.apply(self.row,self.policy),"verified")
            script, name, remove = execute.call_args.args
            self.assertIn("-LocalPort 22",script)
            self.assertIn("-InterfaceAlias $iface",script)
            self.assertIn("192.168.56.50",script)
            self.assertEqual(name,"MiniSOAR-"+"a"*32)
            self.assertFalse(remove)
            adapter.rollback(self.row,self.policy)
            self.assertIn("Remove-NetFirewallRule",execute.call_args.args[0])
            self.assertTrue(execute.call_args.args[2])

    def test_wrong_agent_rejected(self):
        adapter = object.__new__(WindowsFirewall)
        with self.assertRaises(ValueError):
            adapter.apply({**self.row,"agent":"999"},self.policy)

    def test_invalid_iid_rejected(self):
        adapter = object.__new__(WindowsFirewall)
        with self.assertRaises(ValueError):
            adapter.apply({**self.row,"id":"invalid"},self.policy)

    def test_ssh_pins_host_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            key, hosts = Path(tmp)/"key",Path(tmp)/"hosts"
            key.write_text("test fixture");hosts.write_text("test fixture")
            env={"SOAR_SSH_HOST":"192.168.56.102","SOAR_SSH_USER":"labuser",
                 "SOAR_SSH_KEY":str(key),"SOAR_SSH_KNOWN_HOSTS":str(hosts)}
            with patch.dict(os.environ,env), patch("mini_soar.responders.subprocess.run") as run:
                run.return_value.returncode=0
                responder=SSHFirewall(self.policy)
                responder.apply(self.row,self.policy)
                cmd=run.call_args.args[0]
                self.assertIn("StrictHostKeyChecking=yes",cmd)
                self.assertIn("BatchMode=yes",cmd)
                self.assertIn("labuser@192.168.56.102",cmd)
                self.assertIn("WIN-LAB",base64.b64decode(cmd[-1]).decode("utf-16-le"))

    def test_ssh_different_network_denied(self):
        with patch.dict(os.environ,{"SOAR_SSH_HOST":"8.8.8.8"}):
            with self.assertRaises(ValueError):
                SSHFirewall(self.policy)
