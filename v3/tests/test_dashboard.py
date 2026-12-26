import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT=Path(__file__).resolve().parents[1]


class DashboardTests(unittest.TestCase):
    def test_authenticated_simulated_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=Path(tmp)/"demo.db"
            base=[sys.executable,"-m","mini_soar","--db",str(db),"--policy",str(ROOT/"policy.example.json")]
            subprocess.run(base+["demo"],cwd=ROOT,check=True,capture_output=True)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1",0))
                port=sock.getsockname()[1]
            process=subprocess.Popen(base+["serve","--port",str(port)],cwd=ROOT,
                                     stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            try:
                url=process.stdout.readline().strip().split(" ",1)[1]
                token=process.stdout.readline().strip().split(" ",2)[2]
                def call(path, body=None, auth=True, origin=True):
                    headers={}
                    if auth:headers["Authorization"]="Bearer "+token
                    if origin:headers["Origin"]=url.rstrip("/")
                    if body is not None:headers["Content-Type"]="application/json"
                    req=Request(url.rstrip("/")+path,headers=headers,
                                data=json.dumps(body).encode() if body else None)
                    with urlopen(req,timeout=5) as result:
                        return result.read()
                self.assertIn(b"Mini-SOAR",call("/",auth=False))
                with self.assertRaises(HTTPError) as raised:
                    call("/api/state",auth=False)
                self.assertEqual(raised.exception.code,401)
                state=json.loads(call("/api/state"))
                self.assertEqual(state["metrics"]["incidents"],4)
                iid=next(r["id"] for r in state["incidents"] if r["state"]=="pending")
                with self.assertRaises(HTTPError) as raised:
                    call("/api/action",{"id":iid,"action":"approve"},origin=False)
                self.assertEqual(raised.exception.code,403)
                for action,expected in [("approve","approved"),("apply","contained"),("rollback","reverted")]:
                    self.assertEqual(json.loads(call("/api/action",{"id":iid,"action":action}))["state"],expected)
            finally:
                process.terminate()
                process.wait(timeout=10)
                process.stdout.close();process.stderr.close()
