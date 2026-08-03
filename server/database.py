"""SQLite persistence layer (single portable file) for AlphaX C2.

Credential secrets are encrypted at rest with the master key (AES-256-GCM,
nonce||ct stored base64). Everything else is plain JSON for portability.
"""
import json
import os
import sqlite3
import time
import uuid

from . import crypto

SCHEMA = """
CREATE TABLE IF NOT EXISTS implants(
  id TEXT PRIMARY KEY,
  hostname TEXT, username TEXT, os TEXT, arch TEXT,
  pid INTEGER, privileged INTEGER, ip TEXT,
  first_seen REAL, last_seen REAL,
  beacon_count INTEGER DEFAULT 0, jitter_ms INTEGER DEFAULT 5000,
  status TEXT DEFAULT 'active');

CREATE TABLE IF NOT EXISTS tasks(
  id TEXT PRIMARY KEY,
  implant_id TEXT, type TEXT, args TEXT,
  status TEXT DEFAULT 'queued',        -- queued|sent|success|error
  result TEXT, error TEXT,
  created_at REAL, updated_at REAL);

CREATE TABLE IF NOT EXISTS transfers(
  id TEXT PRIMARY KEY,
  implant_id TEXT, direction TEXT,     -- exfil (implant->server) | deliver (server->implant)
  filename TEXT, path TEXT,
  size INTEGER, sha256 TEXT,
  chunks_total INTEGER, chunks_done INTEGER DEFAULT 0,
  created_at REAL, updated_at REAL);

CREATE TABLE IF NOT EXISTS credentials(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  label TEXT, username TEXT, secret_enc TEXT, source TEXT,
  created_at REAL);

CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL, level TEXT, implant_id TEXT, event TEXT, data TEXT);

CREATE TABLE IF NOT EXISTS ai_requests(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL, kind TEXT, payload TEXT,
  status TEXT DEFAULT 'queued');       -- queued|processing|done|error

CREATE TABLE IF NOT EXISTS ai_recommendations(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id INTEGER, ts REAL,
  score REAL, recommendation TEXT, rationale TEXT);

CREATE TABLE IF NOT EXISTS settings(
  key TEXT PRIMARY KEY, value TEXT);
"""


class Database:
    def __init__(self, cfg, master_key):
        self.cfg = cfg
        self.key = master_key
        os.makedirs(cfg["data_dir"], exist_ok=True)
        self.path = os.path.join(cfg["data_dir"], "alphax.db")
        self._init_db()

    def _conn(self):
        c = sqlite3.connect(self.path, timeout=20)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        return c

    def _init_db(self):
        with self._conn() as c:
            c.executescript(SCHEMA)

    # ------------------------------------------------------------ implants
    def register_implant(self, iid, info, ip=None):
        now = time.time()
        with self._conn() as c:
            row = c.execute("SELECT id FROM implants WHERE id=?", (iid,)).fetchone()
            if row:
                c.execute(
                    """UPDATE implants SET hostname=?, username=?, os=?, arch=?, pid=?,
                       privileged=?, ip=?, last_seen=?, beacon_count=beacon_count+1, status='active'
                       WHERE id=?""",
                    (info.get("hostname"), info.get("user"), info.get("os"),
                     info.get("arch"), info.get("pid"),
                     int(bool(info.get("privileged"))), ip, now, iid),
                )
            else:
                c.execute(
                    """INSERT INTO implants
                       (id,hostname,username,os,arch,pid,privileged,ip,first_seen,last_seen,beacon_count,status)
                       VALUES(?,?,?,?,?,?,?,?,?,?,1,'active')""",
                    (iid, info.get("hostname"), info.get("user"), info.get("os"),
                     info.get("arch"), info.get("pid"),
                     int(bool(info.get("privileged"))), ip, now, now),
                )
        return iid

    def touch_implant(self, iid, ip=None):
        with self._conn() as c:
            c.execute(
                "UPDATE implants SET last_seen=?, beacon_count=beacon_count+1, status='active', ip=COALESCE(?,ip) WHERE id=?",
                (time.time(), ip, iid),
            )

    def list_implants(self):
        with self._conn() as c:
            return [dict(r) for r in c.execute(
                "SELECT * FROM implants ORDER BY last_seen DESC")]

    def get_implant(self, iid):
        with self._conn() as c:
            r = c.execute("SELECT * FROM implants WHERE id=?", (iid,)).fetchone()
            return dict(r) if r else None

    def set_implant_status(self, iid, status):
        with self._conn() as c:
            c.execute("UPDATE implants SET status=? WHERE id=?", (status, iid))

    # ---------------------------------------------------------------- tasks
    def create_task(self, implant_id, type_, args=None, task_id=None):
        task_id = task_id or uuid.uuid4().hex
        now = time.time()
        with self._conn() as c:
            c.execute(
                "INSERT INTO tasks(id,implant_id,type,args,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                (task_id, implant_id, type_, json.dumps(args or {}), "queued", now, now),
            )
        return task_id

    def get_tasks(self, implant_id, limit=20):
        """Return queued tasks and mark them 'sent' atomically."""
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM tasks WHERE implant_id=? AND status='queued' ORDER BY created_at LIMIT ?",
                (implant_id, limit)).fetchall()
            if not rows:
                return []
            ids = [r["id"] for r in rows]
            q = ",".join("?" * len(ids))
            c.execute(
                f"UPDATE tasks SET status='sent', updated_at=? WHERE id IN ({q})",
                (time.time(), *ids),
            )
            return [dict(r) for r in rows]

    def complete_task(self, task_id, status, output=None, error=None):
        if output is not None and not isinstance(output, str):
            output = json.dumps(output, default=str)
        if error is not None and not isinstance(error, str):
            error = json.dumps(error, default=str)
        with self._conn() as c:
            c.execute(
                "UPDATE tasks SET status=?, result=?, error=?, updated_at=? WHERE id=?",
                (status, output, error, time.time(), task_id),
            )

    def get_task(self, task_id):
        with self._conn() as c:
            r = c.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
            return dict(r) if r else None

    def tasks_for(self, implant_id, limit=50):
        with self._conn() as c:
            return [dict(r) for r in c.execute(
                "SELECT * FROM tasks WHERE implant_id=? ORDER BY created_at DESC LIMIT ?",
                (implant_id, limit))]

    # ------------------------------------------------------------- transfers
    def start_transfer(self, iid, direction, filename, path, size,
                       sha256=None, chunks_total=1):
        tid = uuid.uuid4().hex
        with self._conn() as c:
            c.execute(
                "INSERT INTO transfers(id,implant_id,direction,filename,path,size,sha256,chunks_total,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (tid, iid, direction, filename, path, size, sha256, chunks_total, time.time()),
            )
        return tid

    def update_transfer(self, tid, done=None, sha256=None):
        with self._conn() as c:
            if done is not None:
                c.execute(
                    "UPDATE transfers SET chunks_done=?, updated_at=? WHERE id=?",
                    (done, time.time(), tid))
            if sha256:
                c.execute("UPDATE transfers SET sha256=? WHERE id=?", (sha256, tid))

    def get_transfer(self, tid):
        with self._conn() as c:
            r = c.execute("SELECT * FROM transfers WHERE id=?", (tid,)).fetchone()
            return dict(r) if r else None

    def list_transfers(self, limit=50):
        with self._conn() as c:
            return [dict(r) for r in c.execute(
                "SELECT * FROM transfers ORDER BY created_at DESC LIMIT ?", (limit,))]

    # ----------------------------------------------------------- credentials
    def _enc_secret(self, secret):
        data = secret.encode() if isinstance(secret, str) else secret
        nonce, ct = crypto.encrypt(self.key, data, b"cred")
        return crypto.b64e(nonce + ct)

    def _dec_secret(self, blob):
        raw = crypto.b64d(blob)
        return crypto.decrypt(self.key, raw[:12], raw[12:], b"cred")

    def add_credential(self, label, username, secret, source="manual"):
        with self._conn() as c:
            c.execute(
                "INSERT INTO credentials(label,username,secret_enc,source,created_at) VALUES(?,?,?,?,?)",
                (label, username, self._enc_secret(secret), source, time.time()),
            )

    def list_credentials(self, reveal=False):
        with self._conn() as c:
            rows = [dict(r) for r in c.execute(
                "SELECT * FROM credentials ORDER BY created_at DESC")]
        if reveal:
            for r in rows:
                try:
                    r["secret"] = self._dec_secret(r.pop("secret_enc")).decode(errors="replace")
                except Exception:
                    r["secret"] = "<decrypt failed>"
        else:
            for r in rows:
                r.pop("secret_enc", None)
                r["secret"] = "*** (use --reveal)"
        return rows

    # --------------------------------------------------------------- events
    def add_event(self, level, implant_id, event, data=None):
        with self._conn() as c:
            c.execute(
                "INSERT INTO events(ts,level,implant_id,event,data) VALUES(?,?,?,?,?)",
                (time.time(), level, implant_id, event,
                 json.dumps(data or {}, default=str)),
            )

    def recent_events(self, limit=200, level=None):
        with self._conn() as c:
            if level:
                rows = c.execute(
                    "SELECT * FROM events WHERE level=? ORDER BY id DESC LIMIT ?",
                    (level, limit)).fetchall()
            else:
                rows = c.execute(
                    "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------ ai
    def enqueue_ai(self, kind, payload):
        with self._conn() as c:
            cur = c.execute(
                "INSERT INTO ai_requests(ts,kind,payload,status) VALUES(?,?,?,?)",
                (time.time(), kind, json.dumps(payload, default=str), "queued"),
            )
            return cur.lastrowid

    def pending_ai(self, n=5):
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM ai_requests WHERE status='queued' ORDER BY id LIMIT ?",
                (n,)).fetchall()
            if rows:
                ids = [r["id"] for r in rows]
                q = ",".join("?" * len(ids))
                c.execute(
                    f"UPDATE ai_requests SET status='processing' WHERE id IN ({q})", ids)
            return [dict(r) for r in rows]

    def complete_ai(self, rid, status):
        with self._conn() as c:
            c.execute("UPDATE ai_requests SET status=? WHERE id=?", (status, rid))

    def add_recommendation(self, request_id, score, recommendation, rationale=""):
        with self._conn() as c:
            c.execute(
                "INSERT INTO ai_recommendations(request_id,ts,score,recommendation,rationale) VALUES(?,?,?,?,?)",
                (request_id, time.time(), float(score), recommendation, rationale),
            )

    def recent_recommendations(self, limit=50):
        with self._conn() as c:
            return [dict(r) for r in c.execute(
                "SELECT * FROM ai_recommendations ORDER BY id DESC LIMIT ?", (limit,))]

    def ai_stats(self):
        with self._conn() as c:
            r = c.execute(
                "SELECT status, COUNT(*) n FROM ai_requests GROUP BY status").fetchall()
            return {row["status"]: row["n"] for row in r}

    # -------------------------------------------------------------- settings
    def get_setting(self, key, default=None):
        with self._conn() as c:
            r = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
            return r["value"] if r else default

    def set_setting(self, key, value):
        with self._conn() as c:
            c.execute(
                "INSERT INTO settings(key,value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, str(value)))
