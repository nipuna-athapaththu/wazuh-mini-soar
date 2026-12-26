"""SQLite event correlation, analyst decisions, and durable response history."""
import contextlib
import hashlib
import json
import sqlite3
import time
import uuid

from .wazuh import canonical, normalize, InvalidAlert

TERMINAL = ("rejected", "reverted")
MAX_LINE = 256 * 1024
SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events(
 event_key TEXT PRIMARY KEY, ts REAL NOT NULL, agent TEXT NOT NULL,
 source TEXT NOT NULL, kind TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS event_window ON events(agent, source, kind, ts);
CREATE TABLE IF NOT EXISTS incidents(
 id TEXT PRIMARY KEY, agent TEXT NOT NULL, source TEXT NOT NULL,
 created REAL NOT NULL, last_seen REAL NOT NULL, failures INTEGER NOT NULL,
 detection TEXT NOT NULL, state TEXT NOT NULL, reason TEXT NOT NULL,
 context TEXT NOT NULL, mode TEXT, scope TEXT, detail TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS active_incident ON incidents(agent, source)
 WHERE state NOT IN ('rejected','reverted');
CREATE TABLE IF NOT EXISTS audit(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, incident TEXT NOT NULL,
 action TEXT NOT NULL, actor TEXT NOT NULL, detail TEXT NOT NULL,
 prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
"""


def audit_hash(ts, incident, action, actor, detail, prev):
    return hashlib.sha256(canonical([ts, incident, action, actor, detail, prev]).encode()).hexdigest()


class Engine:
    def __init__(self, db, policy, adapter):
        self.db = str(db)
        self.policy = policy
        self.adapter = adapter
        with self.connect() as c:
            c.executescript(SCHEMA)

    @contextlib.contextmanager
    def connect(self):
        db = sqlite3.connect(self.db, timeout=15)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def mark_demo(self):
        with self.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            existing = c.execute("SELECT value FROM metadata WHERE key='dataset'").fetchone()
            if not existing and c.execute("SELECT count(*) FROM events").fetchone()[0]:
                raise ValueError("refusing to mix synthetic events into an existing database")
            c.execute("INSERT OR IGNORE INTO metadata VALUES('dataset','demo')")

    @staticmethod
    def _audit(c, iid, action, actor, detail):
        ts = time.time()
        prev = c.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        prev = prev[0] if prev else "0" * 64
        digest = audit_hash(ts, iid, action, actor, detail, prev)
        c.execute("INSERT INTO audit(ts,incident,action,actor,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?)",
                  (ts, iid, action, actor, detail, prev, digest))

    def ingest(self, raw):
        if isinstance(raw, dict) and "parameters" in raw:
            if raw.get("command") != "add":
                raise InvalidAlert("only active-response add envelopes are accepted")
            params = raw.get("parameters")
            raw = params.get("alert") if isinstance(params, dict) else None
        ev = normalize(raw)
        if ev.ts > time.time() + 300:
            raise InvalidAlert("event timestamp is too far in the future")
        with self.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            res = c.execute("INSERT OR IGNORE INTO events VALUES(?,?,?,?,?)",
                            (ev.event_key, ev.ts, ev.agent, ev.source, ev.kind))
            if not res.rowcount:
                return {"result": "duplicate"}
            latest = c.execute("SELECT max(ts) FROM events WHERE agent=? AND source=? AND kind='failed-logon'",
                               (ev.agent, ev.source)).fetchone()[0]
            # Evaluate windows that contain the incoming event, including late-arriving records.
            candidates = c.execute(
                """SELECT anchor.ts, count(*) AS n FROM events anchor JOIN events sample
                   ON sample.agent=anchor.agent AND sample.source=anchor.source
                   AND sample.kind='failed-logon' AND sample.ts BETWEEN anchor.ts-? AND anchor.ts
                   WHERE anchor.agent=? AND anchor.source=? AND anchor.kind='failed-logon'
                     AND anchor.ts BETWEEN ? AND ?
                   GROUP BY anchor.event_key ORDER BY n DESC, anchor.ts DESC LIMIT 1""",
                (self.policy.window_seconds, ev.agent, ev.source, ev.ts, ev.ts+self.policy.window_seconds)).fetchone()
            count = candidates["n"] if candidates else 0
            anchor = candidates["ts"] if candidates else ev.ts
            triggered = ev.kind == "wazuh-correlation" or count >= self.policy.threshold
            active = c.execute("SELECT * FROM incidents WHERE agent=? AND source=? AND state NOT IN ('rejected','reverted')",
                               (ev.agent, ev.source)).fetchone()
            if active:
                c.execute("UPDATE incidents SET last_seen=max(last_seen,?),failures=max(failures,?) WHERE id=?",
                          (ev.ts, count, active["id"]))
                return {"result": "updated", "incident": active["id"]}
            if not triggered:
                return {"result": "recorded"}
            # Historical records may create incidents but cannot approve/apply live if stale.
            previous = c.execute("SELECT max(last_seen) FROM incidents WHERE agent=? AND source=?",
                                 (ev.agent, ev.source)).fetchone()[0]
            if previous is not None and max(ev.ts, anchor) <= previous + self.policy.window_seconds:
                return {"result": "cooldown"}
            iid = uuid.uuid4().hex
            denied = self.policy.decision(ev.agent, ev.source)
            state = "policy_denied" if denied else "pending"
            reason = denied or "analyst approval required"
            detection = "Wazuh rule 100100 / T1110" if ev.kind == "wazuh-correlation" else "Windows 4625 correlation / T1110"
            c.execute("""INSERT INTO incidents(id,agent,source,created,last_seen,failures,detection,state,reason,context)
                         VALUES(?,?,?,?,?,?,?,?,?,?)""",
                      (iid, ev.agent, ev.source, time.time(), max(ev.ts, anchor), count, detection,
                       state, reason, canonical(self.policy.enrich(ev.source))))
            self._audit(c, iid, "incident-created", "engine", state + ": " + reason)
            return {"result": "incident", "incident": iid, "state": state}

    def _scope(self):
        if self.adapter.mode == "simulation":
            return "simulation"
        return canonical([self.adapter.mode, self.policy.live_agent, self.policy.live_hostname,
                          self.policy.lab_interface, getattr(self.adapter, "host", "")])

    def _check_policy(self, row):
        denied = self.policy.decision(row["agent"], row["source"])
        if denied:
            raise ValueError(denied)
        if self.adapter.mode != "simulation":
            if row["agent"] != self.policy.live_agent:
                raise ValueError("endpoint does not match live agent mapping")
            if time.time() - row["last_seen"] > self.policy.response_max_age:
                raise ValueError("incident is stale for live containment")

    def action(self, iid, action, actor):
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 64 or any(ord(ch) < 32 for ch in actor):
            raise ValueError("actor must be a short printable label")
        if action not in ("approve", "reject", "apply", "rollback", "recover"):
            raise ValueError("unknown action")
        with self.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            if self.adapter.mode != "simulation" and c.execute("SELECT value FROM metadata WHERE key='dataset' AND value='demo'").fetchone():
                raise ValueError("live actions are prohibited in a demo database")
            hit = c.execute("SELECT * FROM incidents WHERE id=?", (iid,)).fetchone()
            if not hit:
                raise ValueError("incident not found")
            row = dict(hit)
            state = row["state"]
            if action == "approve" and state == "pending":
                self._check_policy(row)
                c.execute("UPDATE incidents SET state='approved',mode=?,scope=?,detail=? WHERE id=?",
                          (self.adapter.mode, self._scope(), "approved for " + self.adapter.mode, iid))
                self._audit(c, iid, "approve", actor, self.adapter.mode)
                return "approved"
            if action == "reject" and state in ("pending", "policy_denied", "approved"):
                if state == "approved" and row["mode"] != self.adapter.mode:
                    raise ValueError("response mode does not match approval")
                c.execute("UPDATE incidents SET state='rejected' WHERE id=?", (iid,))
                self._audit(c, iid, "reject", actor, "analyst closed without containment")
                return "rejected"
            if row["mode"] != self.adapter.mode or row["scope"] != self._scope():
                raise ValueError("response adapter or endpoint scope does not match approval")
            if action == "recover" and state in ("applying", "rolling_back"):
                c.execute("UPDATE incidents SET state='response_error',detail=? WHERE id=?",
                          ("operator declared interrupted operation; inspect and rollback", iid))
                self._audit(c, iid, "recover", actor, "operator confirmed original worker stopped")
                return "response_error"
            if action == "apply" and state == "approved":
                self._check_policy(row)
                interim, terminal, fn = "applying", "contained", self.adapter.apply
            elif action == "rollback" and state in ("contained", "response_error"):
                interim, terminal, fn = "rolling_back", "reverted", self.adapter.rollback
            else:
                raise ValueError(f"cannot {action} in state {state}")
            c.execute("UPDATE incidents SET state=?,detail=? WHERE id=?", (interim, "operation started", iid))
            self._audit(c, iid, interim, actor, self.adapter.mode)
        # Commit the intent before any external side effect. Interrupted jobs are visible.
        try:
            detail = fn(row, self.policy)
        except Exception:
            terminal = "response_error"
            detail = "response outcome uncertain; inspect named rule and perform rollback"
        with self.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            changed = c.execute("UPDATE incidents SET state=?,detail=? WHERE id=? AND state=?",
                                (terminal, detail, iid, interim))
            if not changed.rowcount:
                raise RuntimeError("operation state changed during execution; inspect manually")
            self._audit(c, iid, terminal, actor, detail)
        return terminal

    def snapshot(self):
        with self.connect() as c:
            c.execute("BEGIN")
            incidents = [dict(r) for r in c.execute("SELECT * FROM incidents ORDER BY created DESC LIMIT 100")]
            audits = [dict(r) for r in c.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT 100")]
            metrics = {"events": c.execute("SELECT count(*) FROM events").fetchone()[0],
                       "incidents": c.execute("SELECT count(*) FROM incidents").fetchone()[0]}
            metrics.update({r["state"]: r["n"] for r in c.execute("SELECT state,count(*) n FROM incidents GROUP BY state")})
        return {"metrics": metrics, "incidents": incidents, "audit": audits, "mode": self.adapter.mode}

    def verify_audit(self):
        prev, expected = "0"*64, 1
        with self.connect() as c:
            for r in c.execute("SELECT * FROM audit ORDER BY seq"):
                digest = audit_hash(r["ts"], r["incident"], r["action"], r["actor"], r["detail"], prev)
                if r["seq"] != expected or r["prev_hash"] != prev or r["hash"] != digest:
                    return False, r["seq"]
                prev, expected = digest, expected + 1
        return True, expected - 1

    def ingest_lines(self, handle):
        counts = {}
        for line in handle:
            if not line.strip():
                continue
            try:
                if len(line) > MAX_LINE:
                    raise InvalidAlert("line exceeds size limit")
                raw = json.loads(line)
                result = self.ingest(raw)["result"]
            except (ValueError, TypeError, UnicodeError, RecursionError):
                result = "ignored-invalid-or-unsupported"
            counts[result] = counts.get(result, 0) + 1
        return counts

