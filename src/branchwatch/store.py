"""All database access: ingest, correlation upserts, incident lifecycle, queries."""
import logging
from datetime import datetime, timedelta, timezone

from . import audit, engine

log = logging.getLogger("branchwatch")
SLA_MINUTES = {1: 5, 2: 15, 3: 60, 4: 240}


class ValidationFailed(Exception): ...
class Conflict(Exception): ...
class NotFound(Exception): ...


def now() -> datetime:
    return datetime.now(timezone.utc)


# ---- topology -------------------------------------------------------------------------------
def load_topology(conn, branch_id: str):
    rows = conn.execute("SELECT id, kind, covers FROM devices WHERE branch_id = %s", (branch_id,)).fetchall()
    if not rows:
        return None
    return engine.Topology(frozenset(r["id"] for r in rows if r["kind"] == "door"),
                           {r["id"]: frozenset(r["covers"]) for r in rows if r["kind"] == "camera"})


def put_topology(conn, branch_id: str, name: str, doors: list, cameras: dict, actor: str):
    if not doors and not cameras:
        raise ValidationFailed("a branch needs at least one device")
    if set(doors) & set(cameras):
        raise ValidationFailed("device ids must be unique within a branch")
    for cam, covers in cameras.items():
        if not set(covers) <= set(doors):
            raise ValidationFailed(f"camera {cam} covers unknown doors {sorted(set(covers) - set(doors))}")
    conn.execute("INSERT INTO branches (id, name) VALUES (%s, %s) ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name",
                 (branch_id, name))
    conn.execute("DELETE FROM devices WHERE branch_id = %s", (branch_id,))
    for d in doors:
        conn.execute("INSERT INTO devices (branch_id, id, kind) VALUES (%s, %s, 'door')", (branch_id, d))
    for c, covers in cameras.items():
        conn.execute("INSERT INTO devices (branch_id, id, kind, covers) VALUES (%s, %s, 'camera', %s)",
                     (branch_id, c, sorted(covers)))
    audit.append(conn, actor, "topology.updated", f"branch:{branch_id}",
                 {"doors": sorted(doors), "cameras": sorted(cameras)})


# ---- ingest ---------------------------------------------------------------------------------
def ingest(conn, events, actor: str, as_of: datetime | None = None) -> dict:
    as_of = as_of or now()
    topos, touched, accepted, duplicates = {}, set(), 0, 0
    for e in events:
        if e.branch_id not in topos:
            topos[e.branch_id] = load_topology(conn, e.branch_id)
        topo = topos[e.branch_id]
        if topo is None:
            raise ValidationFailed(f"unknown branch {e.branch_id}")
        door = e.kind.startswith("door_")
        if e.device_id not in (topo.doors if door else topo.cameras):
            raise ValidationFailed(f"unknown {'door' if door else 'camera'} {e.device_id} in {e.branch_id}")
        row = conn.execute(
            "INSERT INTO events (event_id, branch_id, device_id, kind, occurred_at) VALUES (%s,%s,%s,%s,%s) "
            "ON CONFLICT (event_id) DO NOTHING RETURNING seq",
            (e.event_id, e.branch_id, e.device_id, e.kind, e.occurred_at)).fetchone()
        if row:
            accepted += 1
            touched.add(e.branch_id)
            continue
        old = conn.execute("SELECT branch_id, device_id, kind, occurred_at FROM events WHERE event_id = %s",
                           (e.event_id,)).fetchone()
        if (old["branch_id"], old["device_id"], old["kind"], old["occurred_at"]) != \
                (e.branch_id, e.device_id, e.kind, e.occurred_at):
            raise Conflict(f"event_id {e.event_id} was already used for a different event")
        duplicates += 1
    for branch in sorted(touched):
        evaluate_branch(conn, branch, as_of)
    return {"accepted": accepted, "duplicates": duplicates}


# ---- correlation ----------------------------------------------------------------------------
def evaluate_branch(conn, branch_id: str, as_of: datetime):
    conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("bw:" + branch_id,))
    topo = load_topology(conn, branch_id)
    if topo is None:
        return
    cols = "seq, event_id, device_id, kind, occurred_at"
    rows = conn.execute(
        f"SELECT {cols} FROM events WHERE branch_id = %s AND occurred_at BETWEEN %s AND %s "
        f"UNION ALL SELECT {cols} FROM (SELECT DISTINCT ON (device_id) {cols} FROM events "      # camera state from before the window
        f"WHERE branch_id = %s AND kind IN ('camera_offline','camera_online') AND occurred_at < %s "
        f"ORDER BY device_id, occurred_at DESC, event_id DESC) older",
        (branch_id, as_of - timedelta(hours=24), as_of, branch_id, as_of - timedelta(hours=24))).fetchall()
    evs = [engine.Ev(r["seq"], r["event_id"], r["device_id"], r["kind"], r["occurred_at"]) for r in rows]
    findings = engine.evaluate(topo, evs, as_of)
    for f in findings:
        _upsert(conn, branch_id, f)
    # A back-dated event can move the start of an outage, which changes its identity. Close the stale one
    # so it cannot stay open forever with nothing left to clear it.
    stale = conn.execute(
        "SELECT id FROM incidents WHERE branch_id = %s AND status <> 'resolved' AND rule = ANY(%s) "
        "AND NOT (dedupe_key = ANY(%s)) FOR UPDATE",
        (branch_id, sorted(engine.STATE_RULES), [f.key for f in findings])).fetchall()
    for row in stale:
        conn.execute("UPDATE incidents SET status = 'resolved', resolved_at = now(), updated_at = now(), "
                     "resolution_note = 'superseded by updated event history' WHERE id = %s", (row["id"],))
        audit.append(conn, "system", "incident.auto_resolved", f"incident:{row['id']}", {"reason": "superseded"})


def _sla(opened_at: datetime, priority: int) -> datetime:
    return opened_at + timedelta(minutes=SLA_MINUTES[priority])


def _upsert(conn, branch_id: str, f: engine.Finding):
    row = conn.execute("SELECT id, priority, status, summary FROM incidents "
                       "WHERE branch_id = %s AND rule = %s AND dedupe_key = %s FOR UPDATE",
                       (branch_id, f.rule, f.key)).fetchone()
    if row is None:
        done = not f.active
        incident = conn.execute(
            "INSERT INTO incidents (branch_id, rule, subject, dedupe_key, priority, status, summary, opened_at, "
            "resolved_at, resolution_note, sla_due_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
            (branch_id, f.rule, f.subject, f.key, f.priority, "resolved" if done else "open", f.summary,
             f.opened_at, f.closed_at if done else None, "condition cleared before review" if done else None,
             _sla(f.opened_at, f.priority))).fetchone()["id"]
        audit.append(conn, "system", "incident.opened", f"incident:{incident}",
                     {"branch": branch_id, "rule": f.rule, "priority": f.priority})
        if done:
            audit.append(conn, "system", "incident.auto_resolved", f"incident:{incident}", {})
    elif row["status"] != "resolved":
        incident, priority = row["id"], min(row["priority"], f.priority)
        if priority != row["priority"]:
            conn.execute("UPDATE incidents SET priority = %s, sla_due_at = %s, updated_at = now() WHERE id = %s",
                         (priority, _sla(f.opened_at, priority), incident))
            audit.append(conn, "system", "incident.escalated", f"incident:{incident}",
                         {"from": row["priority"], "to": priority})
        if f.summary != row["summary"]:
            conn.execute("UPDATE incidents SET summary = %s, updated_at = now() WHERE id = %s", (f.summary, incident))
        if not f.active and f.rule in engine.STATE_RULES:
            conn.execute("UPDATE incidents SET status = 'resolved', resolved_at = %s, "
                         "resolution_note = 'condition cleared', updated_at = now() WHERE id = %s",
                         (f.closed_at, incident))
            audit.append(conn, "system", "incident.auto_resolved", f"incident:{incident}", {})
    else:
        return
    for seq in f.evidence:
        conn.execute("INSERT INTO incident_events (incident_id, event_seq) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                     (incident, seq))


def tick(conn, as_of: datetime | None = None) -> int:
    """Time-based rules (an outage turns 10 minutes old) need a clock, not an event. One replica wins the lock."""
    if not conn.execute("SELECT pg_try_advisory_xact_lock(7002) AS ok").fetchone()["ok"]:
        return 0
    as_of = as_of or now()
    branches = [r["branch_id"] for r in conn.execute(
        "SELECT DISTINCT branch_id FROM events WHERE occurred_at > %s", (as_of - timedelta(hours=24),))]
    for b in branches:
        evaluate_branch(conn, b, as_of)
    return len(branches)


# ---- incident lifecycle ---------------------------------------------------------------------
def _transition(conn, incident_id: int, actor: str, to: str, note: str | None):
    row = conn.execute("SELECT status FROM incidents WHERE id = %s FOR UPDATE", (incident_id,)).fetchone()
    if row is None:
        raise NotFound(f"incident {incident_id}")
    allowed = {"acknowledged": ("open",), "resolved": ("open", "acknowledged")}[to]
    if row["status"] not in allowed:
        raise Conflict(f"incident is {row['status']}")
    if to == "acknowledged":
        conn.execute("UPDATE incidents SET status = 'acknowledged', acknowledged_by = %s, updated_at = now() WHERE id = %s",
                     (actor, incident_id))
    else:
        conn.execute("UPDATE incidents SET status = 'resolved', resolved_at = now(), resolution_note = %s, "
                     "updated_at = now() WHERE id = %s", (note, incident_id))
    audit.append(conn, actor, f"incident.{to}", f"incident:{incident_id}", {"note": note or ""})
    return get_incident(conn, incident_id)


def acknowledge(conn, incident_id, actor, note=None):
    return _transition(conn, incident_id, actor, "acknowledged", note)


def resolve(conn, incident_id, actor, note=None):
    return _transition(conn, incident_id, actor, "resolved", note)


# ---- queries --------------------------------------------------------------------------------
def list_incidents(conn, status=None, branch=None, limit=100):
    where, args = [], []
    if status == "active":
        where.append("status <> 'resolved'")
    elif status:
        where.append("status = %s"); args.append(status)
    if branch:
        where.append("branch_id = %s"); args.append(branch)
    sql = "SELECT * FROM incidents" + (" WHERE " + " AND ".join(where) if where else "")
    sql += " ORDER BY (status = 'resolved'), priority, opened_at DESC LIMIT %s"
    return conn.execute(sql, (*args, limit)).fetchall()


def get_incident(conn, incident_id):
    row = conn.execute("SELECT * FROM incidents WHERE id = %s", (incident_id,)).fetchone()
    if row is None:
        raise NotFound(f"incident {incident_id}")
    row["events"] = conn.execute(
        "SELECT e.seq, e.event_id, e.device_id, e.kind, e.occurred_at FROM incident_events ie "
        "JOIN events e ON e.seq = ie.event_seq WHERE ie.incident_id = %s ORDER BY e.occurred_at", (incident_id,)).fetchall()
    return row


def branch_overview(conn):
    state = now()
    branches = conn.execute("SELECT id, name FROM branches ORDER BY id").fetchall()
    devices = conn.execute("SELECT branch_id, id, kind, covers FROM devices ORDER BY id").fetchall()
    last = {(r["branch_id"], r["device_id"]): r for r in conn.execute(
        "SELECT DISTINCT ON (branch_id, device_id) branch_id, device_id, kind, occurred_at FROM events "
        "WHERE occurred_at <= %s ORDER BY branch_id, device_id, occurred_at DESC, event_id DESC", (state,))}
    open_inc = {r["branch_id"]: r for r in conn.execute(
        "SELECT branch_id, count(*) AS n, min(priority) AS worst FROM incidents "
        "WHERE status <> 'resolved' GROUP BY branch_id")}
    out = []
    for b in branches:
        devs = []
        for d in (d for d in devices if d["branch_id"] == b["id"]):
            ev = last.get((b["id"], d["id"]))
            if d["kind"] == "camera":
                devs.append({"id": d["id"], "kind": "camera", "covers": d["covers"],
                             "online": not (ev and ev["kind"] == "camera_offline")})
            else:
                alarm = bool(ev and ev["kind"].startswith("door_") and state - ev["occurred_at"] < timedelta(minutes=15))
                devs.append({"id": d["id"], "kind": "door", "covers": [], "alarm": alarm,
                             "last_event": ev["kind"] if ev else None})
        inc = open_inc.get(b["id"])
        out.append({"id": b["id"], "name": b["name"], "devices": devs,
                    "open_incidents": inc["n"] if inc else 0, "worst_priority": inc["worst"] if inc else None})
    return out


def stats(conn) -> dict:
    by_p = {r["priority"]: r["n"] for r in conn.execute(
        "SELECT priority, count(*) AS n FROM incidents WHERE status <> 'resolved' GROUP BY priority")}
    row = conn.execute(
        "SELECT count(*) FILTER (WHERE status <> 'resolved' AND sla_due_at < now()) AS overdue, "
        "coalesce(extract(epoch FROM now() - min(opened_at) FILTER (WHERE status <> 'resolved')), 0)::bigint AS oldest "
        "FROM incidents").fetchone()
    head = conn.execute("SELECT count(*) AS n, (SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1) AS head "
                        "FROM audit_log").fetchone()
    return {"open": {f"p{p}": by_p.get(p, 0) for p in (1, 2, 3, 4)}, "overdue": row["overdue"],
            "oldest_open_seconds": row["oldest"],
            "events_last_hour": conn.execute("SELECT count(*) AS n FROM events WHERE received_at > now() - interval '1 hour'").fetchone()["n"],
            "branches": conn.execute("SELECT count(*) AS n FROM branches").fetchone()["n"],
            "audit": {"entries": head["n"], "head": head["head"]}}
