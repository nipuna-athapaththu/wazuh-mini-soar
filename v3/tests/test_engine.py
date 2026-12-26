import io
from contextlib import closing
import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from mini_soar.demo import event, fixtures
from mini_soar.engine import Engine
from mini_soar.policy import Policy
from mini_soar.responders import Simulation, WindowsFirewall, SSHFirewall
from mini_soar.wazuh import normalize, InvalidAlert
from mini_soar.notifications import notify_discord

ROOT = Path(__file__).resolve().parents[1]


class FakeLive(Simulation):
    mode = "windows-local"


class BrokenSimulation(Simulation):
    def apply(self, incident, policy):
        raise TimeoutError("uncertain outcome")


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "test.db"
        self.policy = Policy.load(ROOT / "policy.example.json")
        self.engine = Engine(self.db, self.policy, Simulation())
        self.now = time.time()-40

    def emit(self, n, ip="192.168.56.50", agent="001", step=5):
        return [self.engine.ingest(event(self.now+i*step, ip, agent, i)) for i in range(n)]

    def incident(self):
        return self.emit(5)[-1]["incident"]

    def test_threshold(self):
        self.assertEqual(self.emit(4)[-1]["result"], "recorded")
        self.assertEqual(self.emit(5)[-1]["state"], "pending")
        self.assertEqual(self.engine.snapshot()["metrics"]["events"], 5)

    def test_outside_window(self):
        self.assertEqual(self.emit(5, step=-61)[-1]["result"], "recorded")

    def test_per_endpoint(self):
        self.emit(3)
        self.emit(3, agent="002")
        self.assertEqual(self.engine.snapshot()["metrics"]["incidents"], 0)

    def test_per_source(self):
        self.emit(3)
        self.emit(3, ip="192.168.56.51")
        self.assertEqual(self.engine.snapshot()["metrics"]["incidents"], 0)

    def test_replay(self):
        self.emit(4)
        self.assertTrue(all(x["result"]=="duplicate" for x in self.emit(4)))
        self.assertEqual(self.engine.snapshot()["metrics"]["incidents"], 0)

    def test_late_arrival(self):
        for i in [4,2,1,3,0]:
            result = self.engine.ingest(event(self.now+i*5,"192.168.56.50","001",i))
        self.assertEqual(result["state"], "pending")

    def test_direct_wazuh_rule(self):
        result = self.engine.ingest(event(self.now,"192.168.56.50","001",1,True))
        self.assertEqual(result["state"],"pending")
        self.assertEqual(self.emit(5)[-1]["result"],"updated")
        self.assertEqual(self.engine.snapshot()["metrics"]["incidents"],1)

    def test_allowlist(self):
        iid = self.emit(5,ip="192.168.56.1")[-1]["incident"]
        self.assertEqual(self.engine.snapshot()["incidents"][0]["state"],"policy_denied")
        with self.assertRaises(ValueError):
            self.engine.action(iid,"approve","tester")

    def test_out_of_lab(self):
        self.assertEqual(self.emit(5,ip="8.8.8.8")[-1]["state"],"policy_denied")

    def test_unknown_agent(self):
        self.assertEqual(self.emit(5,agent="999")[-1]["state"],"policy_denied")

    def test_manual_response(self):
        iid = self.incident()
        with self.assertRaises(ValueError):
            self.engine.action(iid,"apply","tester")
        self.assertEqual(self.engine.action(iid,"approve","tester"),"approved")
        self.assertEqual(self.engine.action(iid,"apply","tester"),"contained")
        with self.assertRaises(ValueError):
            self.engine.action(iid,"apply","tester")
        self.assertEqual(self.engine.action(iid,"rollback","tester"),"reverted")
        self.assertTrue(self.engine.verify_audit()[0])

    def test_response_mode_binding(self):
        iid = self.incident()
        self.engine.action(iid,"approve","tester")
        other = Engine(self.db,self.policy,FakeLive())
        with self.assertRaises(ValueError):
            other.action(iid,"apply","tester")

    def test_uncertain_response(self):
        iid = self.incident()
        engine = Engine(self.db,self.policy,BrokenSimulation())
        engine.action(iid,"approve","tester")
        self.assertEqual(engine.action(iid,"apply","tester"),"response_error")
        self.assertEqual(engine.action(iid,"rollback","tester"),"reverted")

    def test_tamper_detection(self):
        self.incident()
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("UPDATE audit SET detail='altered'")
            db.commit()
        self.assertFalse(self.engine.verify_audit()[0])

    def test_input_validation(self):
        for ip in ["127.0.0.1","0.0.0.0","224.0.0.1","192.168.56.50;bad"]:
            with self.assertRaises(InvalidAlert):
                normalize(event(self.now,ip,"001",1))
        result = self.engine.ingest_lines(io.StringIO("bad\n{}\n"))
        self.assertEqual(result["ignored-invalid-or-unsupported"],2)

    def test_envelope(self):
        raw = event(self.now,"192.168.56.50","001",1,True)
        self.assertEqual(self.engine.ingest({"command":"add","parameters":{"alert":raw}})["state"],"pending")
        with self.assertRaises(InvalidAlert):
            self.engine.ingest({"command":"delete","parameters":{"alert":raw}})

    def test_demo(self):
        self.engine.mark_demo()
        for raw in fixtures():
            self.engine.ingest(raw)
        self.assertEqual(self.engine.snapshot()["metrics"],
                         {"events":19,"incidents":4,"pending":2,"policy_denied":2})
        live = Engine(self.db,self.policy,FakeLive())
        with self.assertRaisesRegex(ValueError,"demo database"):
            live.action(self.engine.snapshot()["incidents"][0]["id"],"approve","tester")

    def test_demo_does_not_mix(self):
        self.emit(1)
        with self.assertRaises(ValueError):
            self.engine.mark_demo()

    def test_notification_validates_destination(self):
        with patch.dict(os.environ, {"SOAR_DISCORD_WEBHOOK":"https://example.com/api/webhooks/123/token"}):
            with self.assertRaises(ValueError):
                notify_discord({"state":"pending"})

    def test_correlated_low_level_rejected(self):
        raw = event(self.now,"192.168.56.50","001",1,True)
        raw["rule"]["level"] = 1
        with self.assertRaises(InvalidAlert):
            normalize(raw)


if __name__ == "__main__":
    unittest.main()

