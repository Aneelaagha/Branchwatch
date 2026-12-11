"""Tamper-evident audit trail: every row commits to the hash of the row before it.

Editing or deleting any past row breaks every later hash, and verify() says where. Because a chain
cannot show that rows were cut off the end, the head hash and length are published (see /v1/stats)
so an external system such as Zabbix can notice a rollback.
"""
import hashlib
import json
from datetime import datetime, timezone

GENESIS = "0" * 64
LOCK = 7001


def canonical(detail: dict) -> str:
    return json.dumps(detail, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(prev: str, at: datetime, actor: str, action: str, subject: str, detail: dict) -> str:
    stamp = at.astimezone(timezone.utc).isoformat()
    payload = "\x1f".join([prev, stamp, actor, action, subject, canonical(detail)])
    return hashlib.sha256(payload.encode()).hexdigest()


def append(conn, actor: str, action: str, subject: str, detail: dict | None = None) -> str:
    """Add one entry inside the caller's transaction. Details must hold only strings, ints, bools, lists."""
    detail = detail or {}
    conn.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK,))      # one writer at a time keeps the chain linear
    last = conn.execute("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    prev = last["hash"] if last else GENESIS
    at = datetime.now(timezone.utc)
    value = digest(prev, at, actor, action, subject, detail)
    conn.execute("INSERT INTO audit_log (at, actor, action, subject, detail, prev_hash, hash) "
                 "VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s)",
                 (at, actor, action, subject, canonical(detail), prev, value))
    return value


def verify(conn) -> dict:
    prev, checked = GENESIS, 0
    with conn.cursor() as cur:
        cur.execute("SELECT seq, at, actor, action, subject, detail, prev_hash, hash FROM audit_log ORDER BY seq")
        for row in cur:
            if row["prev_hash"] != prev:
                return {"ok": False, "checked": checked, "first_bad_seq": row["seq"], "reason": "broken link"}
            expected = digest(prev, row["at"], row["actor"], row["action"], row["subject"], row["detail"])
            if row["hash"] != expected:
                return {"ok": False, "checked": checked, "first_bad_seq": row["seq"], "reason": "content changed"}
            prev, checked = row["hash"], checked + 1
    return {"ok": True, "checked": checked, "head": prev}
