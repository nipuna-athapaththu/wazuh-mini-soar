"""Loopback-only dashboard. Browser actions are always simulated."""
import hmac
import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

STATIC = Path(__file__).parent / "static"


def serve(engine, port):
    if engine.adapter.mode != "simulation":
        raise ValueError("dashboard only supports simulated actions; use the CLI for live response")
    token = secrets.token_urlsafe(32)
    host = f"127.0.0.1:{port}"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send(self, status, data, ctype):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(data)

        def reply(self, status, obj):
            self.send(status, json.dumps(obj, ensure_ascii=True).encode(), "application/json")

        def valid_host(self):
            return self.headers.get("Host") == host

        def authorized(self):
            supplied = self.headers.get("Authorization", "")
            return supplied.isascii() and hmac.compare_digest(supplied, "Bearer "+token)

        def do_GET(self):
            if not self.valid_host():
                return self.reply(403, {"error": "invalid host"})
            path = urlsplit(self.path).path
            if path == "/api/state":
                if not self.authorized():
                    return self.reply(401, {"error": "token required"})
                return self.reply(200, engine.snapshot())
            files = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "application/javascript"),
                     "/style.css": ("style.css", "text/css")}
            if path in files:
                filename, mime = files[path]
                return self.send(200, (STATIC / filename).read_bytes(), mime+"; charset=utf-8")
            return self.reply(404, {"error": "not found"})

        def do_POST(self):
            if not self.valid_host() or self.headers.get("Origin") != "http://"+host or not self.authorized():
                return self.reply(403, {"error": "invalid origin or token"})
            if self.path != "/api/action":
                return self.reply(404, {"error": "not found"})
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 1 <= size <= 4096 or self.headers.get("Content-Type") != "application/json":
                    raise ValueError("invalid body")
                body = json.loads(self.rfile.read(size))
                if not isinstance(body, dict) or body.get("action") not in ("approve", "reject", "apply", "rollback"):
                    raise ValueError("invalid action")
                result = engine.action(body["id"], body["action"], "local-dashboard")
                return self.reply(200, {"state": result})
            except (ValueError, TypeError, KeyError) as exc:
                return self.reply(400, {"error": str(exc)})

    with ThreadingHTTPServer(("127.0.0.1", port), Handler) as server:
        print(f"Dashboard: http://{host}/", flush=True)
        print(f"Session token: {token}", flush=True)
        print("Simulation only. Press Ctrl+C to stop.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
