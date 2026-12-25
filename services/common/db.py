"""Database helpers shared by all services."""
import hashlib
import json
import os

from fastapi import Header, HTTPException
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb, set_json_dumps
from psycopg_pool import ConnectionPool

from .config import API_TOKEN

set_json_dumps(lambda o: json.dumps(o, default=str))
_pool = None


def pool():
    global _pool
    if _pool is None:
        _pool = ConnectionPool(os.environ["DATABASE_URL"], min_size=1, max_size=8, open=True, kwargs={"row_factory": dict_row})
    return _pool


def query(sql, args=None):
    with pool().connection() as c:
        cur = c.execute(sql, args)
        return cur.fetchall() if cur.description else []


def one(sql, args=None):
    rows = query(sql, args)
    return rows[0] if rows else None


def audit(actor, action, detail):
    """Append-only log. Each row stores the hash of the row before it, so edits are detectable."""
    text = json.dumps(detail, sort_keys=True, default=str)
    with pool().connection() as c:
        c.execute("SELECT pg_advisory_xact_lock(411)")
        prev = c.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = prev["hash"] if prev else "start"
        h = hashlib.sha256(f"{prev}|{actor}|{action}|{text}".encode()).hexdigest()
        c.execute("INSERT INTO audit(actor,action,detail,prev_hash,hash) VALUES(%s,%s,%s,%s,%s)", (actor, action, text, prev, h))


def verify_audit():
    prev = "start"
    for r in query("SELECT * FROM audit ORDER BY id"):
        if r["prev_hash"] != prev or r["hash"] != hashlib.sha256(f"{prev}|{r['actor']}|{r['action']}|{r['detail']}".encode()).hexdigest():
            return {"valid": False, "broken_at": r["id"]}
        prev = r["hash"]
    return {"valid": True}


def service_only(x_service_token: str = Header("")):
    """Internal endpoints need the shared token from .env."""
    if not API_TOKEN or x_service_token != API_TOKEN:
        raise HTTPException(401, "missing or wrong X-Service-Token")
