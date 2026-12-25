"""Local SQLite store, hash-chained audit log and content-addressed evidence vault."""

import hashlib
import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

DATA = Path(os.environ.get("VALAI_DATA", Path(__file__).resolve().parent.parent / "data"))
GENESIS = "0" * 64
_local = threading.local()

SCHEMA = """
CREATE TABLE IF NOT EXISTS config(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL COLLATE NOCASE, password TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','officer')), created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, seen REAL NOT NULL);
CREATE TABLE IF NOT EXISTS imports(
  id INTEGER PRIMARY KEY, filename TEXT NOT NULL, sha256 TEXT UNIQUE NOT NULL, rows INTEGER NOT NULL,
  by TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS complaints(
  id INTEGER PRIMARY KEY, import_id INTEGER NOT NULL REFERENCES imports(id), row INTEGER NOT NULL,
  ref TEXT UNIQUE NOT NULL, date TEXT, category TEXT, district TEXT, amount TEXT, narrative TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sites(
  id INTEGER PRIMARY KEY, host TEXT UNIQUE NOT NULL, domain TEXT NOT NULL, url TEXT NOT NULL,
  origin TEXT NOT NULL, origin_detail TEXT, state TEXT NOT NULL DEFAULT 'queued',
  monitored INTEGER NOT NULL DEFAULT 0, operator_id INTEGER, assessment TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS indicators(
  id INTEGER PRIMARY KEY, complaint_id INTEGER NOT NULL REFERENCES complaints(id), type TEXT NOT NULL,
  value TEXT NOT NULL, context TEXT NOT NULL, method TEXT NOT NULL, site_id INTEGER REFERENCES sites(id),
  UNIQUE(complaint_id, type, value));
CREATE INDEX IF NOT EXISTS ix_indicators_value ON indicators(type, value);
CREATE INDEX IF NOT EXISTS ix_indicators_site ON indicators(site_id);
CREATE TABLE IF NOT EXISTS captures(
  id INTEGER PRIMARY KEY, site_id INTEGER NOT NULL REFERENCES sites(id), at TEXT NOT NULL,
  outcome TEXT NOT NULL, facts TEXT NOT NULL, intel TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_captures_site ON captures(site_id, id);
CREATE TABLE IF NOT EXISTS fingerprints(
  site_id INTEGER NOT NULL REFERENCES sites(id), type TEXT NOT NULL, value TEXT NOT NULL,
  detail TEXT NOT NULL, source TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
  current INTEGER NOT NULL DEFAULT 1, PRIMARY KEY(site_id, type, value));
CREATE TABLE IF NOT EXISTS operators(
  id INTEGER PRIMARY KEY, confirmed_by TEXT, confirmed_at TEXT, remarks TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS link_decisions(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('fingerprint','sites')), a TEXT NOT NULL,
  b TEXT NOT NULL, decision TEXT NOT NULL CHECK(decision IN ('approve','reject')), by TEXT NOT NULL,
  at TEXT NOT NULL, UNIQUE(kind, a, b));
CREATE TABLE IF NOT EXISTS reviews(
  id INTEGER PRIMARY KEY, site_id INTEGER NOT NULL REFERENCES sites(id), decision TEXT NOT NULL,
  category TEXT NOT NULL, remarks TEXT NOT NULL, capture_id INTEGER, by TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS flag_reviews(
  site_id INTEGER NOT NULL REFERENCES sites(id), flag TEXT NOT NULL,
  decision TEXT NOT NULL CHECK(decision IN ('confirmed','rejected')), by TEXT NOT NULL, at TEXT NOT NULL,
  PRIMARY KEY(site_id, flag));
CREATE TABLE IF NOT EXISTS intel_entries(
  id INTEGER PRIMARY KEY, type TEXT NOT NULL, value TEXT NOT NULL, status TEXT NOT NULL,
  source TEXT NOT NULL, reliability TEXT NOT NULL, reason TEXT NOT NULL, at TEXT NOT NULL,
  UNIQUE(type, value, source));
CREATE TABLE IF NOT EXISTS notices(
  id INTEGER PRIMARY KEY, operator_id INTEGER, kind TEXT NOT NULL, target TEXT NOT NULL, content TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'draft', by TEXT NOT NULL, at TEXT NOT NULL, approved_by TEXT, approved_at TEXT);
CREATE TABLE IF NOT EXISTS notice_sites(
  notice_id INTEGER NOT NULL REFERENCES notices(id), site_id INTEGER NOT NULL REFERENCES sites(id),
  PRIMARY KEY(notice_id, site_id));
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, site_id INTEGER, title TEXT NOT NULL, detail TEXT NOT NULL,
  at TEXT NOT NULL, seen_by TEXT);
CREATE TABLE IF NOT EXISTS watch_seen(domain TEXT PRIMARY KEY, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS evidence(
  sha256 TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, bytes INTEGER NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS steps(
  id INTEGER PRIMARY KEY, at TEXT NOT NULL, agent TEXT NOT NULL, site_id INTEGER, message TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL,
  prev TEXT NOT NULL, hash TEXT NOT NULL);
"""
# Records that must never be rewritten through the application.
SCHEMA += "".join(
    f"CREATE TRIGGER IF NOT EXISTS {t}_no_{op.lower()} BEFORE {op} ON {t} "
    f"BEGIN SELECT RAISE(ABORT, '{t} is append-only'); END;\n"
    for t in ("audit", "captures", "reviews", "evidence", "imports")
    for op in ("UPDATE", "DELETE")
)


def now():
    return datetime.now(UTC).isoformat(timespec="seconds")


def init(path=None):
    """Point the store at a data folder and create the schema."""
    global DATA
    if path:
        DATA = Path(path)
    (DATA / "evidence").mkdir(parents=True, exist_ok=True)
    _local.__dict__.clear()
    conn().executescript(SCHEMA)


def conn():
    """One connection per thread; statements autocommit unless inside tx()."""
    c = getattr(_local, "conn", None)
    if c is None or _local.path != DATA:
        c = sqlite3.connect(DATA / "valai.db", isolation_level=None, timeout=30)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA foreign_keys=ON")
        _local.conn, _local.path = c, DATA
    return c


@contextmanager
def tx():
    """Write transaction. Nested use joins the outer transaction."""
    c = conn()
    if c.in_transaction:
        yield c
        return
    c.execute("BEGIN IMMEDIATE")
    try:
        yield c
    except BaseException:
        c.execute("ROLLBACK")
        raise
    c.execute("COMMIT")


def rows(sql, *args):
    return [dict(r) for r in conn().execute(sql, args)]


def one(sql, *args):
    r = conn().execute(sql, args).fetchone()
    return dict(r) if r else None


def _digest(prev, at, actor, action, detail):
    return hashlib.sha256(f"{prev}\x1f{at}\x1f{actor}\x1f{action}\x1f{detail}".encode()).hexdigest()


def audit(actor, action, **detail):
    text = json.dumps(detail, ensure_ascii=False, sort_keys=True)
    with tx() as c:
        last = c.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev, at = (last["hash"] if last else GENESIS), now()
        c.execute(
            "INSERT INTO audit(at,actor,action,detail,prev,hash) VALUES(?,?,?,?,?,?)",
            (at, actor, action, text, prev, _digest(prev, at, actor, action, text)),
        )


def step(agent, message, site_id=None):
    conn().execute(
        "INSERT INTO steps(at,agent,site_id,message) VALUES(?,?,?,?)", (now(), agent, site_id, message)
    )


def alert(kind, title, detail, site_id=None):
    conn().execute(
        "INSERT INTO alerts(kind,site_id,title,detail,at) VALUES(?,?,?,?,?)",
        (kind, site_id, title, detail, now()),
    )


def evidence_path(sha):
    return DATA / "evidence" / sha


def store_evidence(content, kind, name):
    """Save bytes under their own SHA-256 and return the hash."""
    sha = hashlib.sha256(content).hexdigest()
    path = evidence_path(sha)
    if not path.exists():
        tmp = path.with_suffix(f".{threading.get_ident()}.tmp")
        tmp.write_bytes(content)
        os.replace(tmp, path)
    conn().execute(
        "INSERT OR IGNORE INTO evidence(sha256,kind,name,bytes,at) VALUES(?,?,?,?,?)",
        (sha, kind, name, len(content), now()),
    )
    return sha


def verify_integrity():
    """Recompute the whole audit chain and re-hash every evidence file."""
    prev, broken, count = GENESIS, None, 0
    for r in conn().execute("SELECT * FROM audit ORDER BY id"):
        count += 1
        good = _digest(prev, r["at"], r["actor"], r["action"], r["detail"])
        if broken is None and (r["prev"] != prev or r["hash"] != good):
            broken = r["id"]
        prev = r["hash"]
    bad, files = [], rows("SELECT sha256,name FROM evidence")
    for f in files:
        path = evidence_path(f["sha256"])
        if not path.exists():
            bad.append({**f, "problem": "missing"})
        elif hashlib.sha256(path.read_bytes()).hexdigest() != f["sha256"]:
            bad.append({**f, "problem": "altered"})
    return {
        "ok": broken is None and not bad,
        "audit_entries": count,
        "broken_at": broken,
        "head": prev,
        "evidence_files": len(files),
        "bad_evidence": bad,
    }
