"""Command-line interface. Live response is separately opted in for every action."""
import argparse
import json
import sys
from pathlib import Path

from .demo import fixtures
from .engine import Engine
from .policy import Policy
from .responders import Simulation, WindowsFirewall, SSHFirewall
from .web import serve
from .notifications import notify_discord


def main():
    p = argparse.ArgumentParser(description="Mini-SOAR v3 portfolio lab")
    p.add_argument("--db", default="soar.db")
    p.add_argument("--policy", default="policy.example.json")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="ingest clearly synthetic records into a demo DB")
    ingest = sub.add_parser("ingest", help="ingest Wazuh newline-delimited JSON")
    ingest.add_argument("file", help="file path or - for stdin")
    sub.add_parser("status")
    sub.add_parser("verify-audit")
    notify = sub.add_parser("notify", help="explicitly send one incident summary to Discord")
    notify.add_argument("incident")
    notify.add_argument("--confirm-send", action="store_true")
    browser = sub.add_parser("serve")
    browser.add_argument("--port", type=int, default=8765)
    action = sub.add_parser("action")
    action.add_argument("operation", choices=["approve", "reject", "apply", "rollback", "recover"])
    action.add_argument("incident")
    action.add_argument("--actor", required=True)
    action.add_argument("--mode", default="simulation", choices=["simulation", "windows-local", "windows-ssh"])
    action.add_argument("--confirm-live", action="store_true")
    action.add_argument("--confirm-worker-stopped", action="store_true")
    args = p.parse_args()
    try:
        policy = Policy.load(args.policy)
        # Keep each database in its own private, operator-controlled directory.
        adapter = Simulation()
        if args.command == "action":
            if args.mode != "simulation":
                if not args.confirm_live:
                    raise ValueError("live response requires --confirm-live")
                adapter = WindowsFirewall(policy) if args.mode == "windows-local" else SSHFirewall(policy)
            if args.operation == "recover" and not args.confirm_worker_stopped:
                raise ValueError("recover requires --confirm-worker-stopped after verifying original worker ended")
        if args.command == "demo" and args.db == "soar.db":
            args.db = "demo.db"
        if args.command == "serve" and not 1024 <= args.port <= 65535:
            raise ValueError("port must be 1024-65535")
        engine = Engine(args.db, policy, adapter)
        if args.command == "demo":
            engine.mark_demo()
            result = [engine.ingest(e) for e in fixtures()]
        elif args.command == "ingest":
            if args.file == "-":
                result = engine.ingest_lines(sys.stdin)
            else:
                with open(args.file, encoding="utf-8-sig") as stream:
                    result = engine.ingest_lines(stream)
        elif args.command == "status":
            result = engine.snapshot()
        elif args.command == "action":
            result = {"state": engine.action(args.incident, args.operation, args.actor)}
            print(json.dumps(result)); return 1 if result["state"] == "response_error" else 0
        elif args.command == "notify":
            if not args.confirm_send:
                raise ValueError("notification requires --confirm-send")
            row = next((i for i in engine.snapshot()["incidents"] if i["id"] == args.incident), None)
            if not row:
                raise ValueError("incident not found in latest 100")
            notify_discord(row)
            result = {"notification": "accepted by Discord"}
        elif args.command == "verify-audit":
            ok, count = engine.verify_audit()
            print(json.dumps({"valid": ok, "rows_or_failed_sequence": count}))
            return 0 if ok else 1
        else:
            serve(engine, args.port)
            return 0
        print(json.dumps(result, indent=2))
        return 0
    except (ValueError, OSError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())



