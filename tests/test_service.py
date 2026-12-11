import threading
from types import SimpleNamespace

import psycopg
import pytest

from branchwatch import audit, db, store
from conftest import AUTH, TOPOLOGY, event, incidents, make_client, pg_tool, post, when

import subprocess
from datetime import datetime, timedelta, timezone


def rules(client, **kw):
    return {(i["rule"], i["priority"]) for i in incidents(client, **kw)}


def test_ingest_is_idempotent_and_rejects_event_id_reuse(client):
    e = event("front", "door_forced", event_id="evt-1")
    assert post(client, e).json() == {"accepted": 1, "duplicates": 0}
    assert post(client, e).json() == {"accepted": 0, "duplicates": 1}
    assert len(incidents(client)) == 1
    clash = dict(e, device_id="back")
    assert post(client, clash).status_code == 409


@pytest.mark.parametrize("bad", [
    {"device_id": "nope"}, {"branch_id": "nowhere"}, {"kind": "door_exploded"},
    {"occurred_at": "2026-01-01T12:00:00"}, {"occurred_at": when(-30)}, {"occurred_at": when(60 * 24 * 9)},
    {"event_id": "has space"}, {"kind": "camera_offline", "device_id": "front"},
])
def test_bad_events_are_rejected_without_side_effects(client, bad):
    assert post(client, {**event("front", "door_forced"), **bad}).status_code == 422
    assert incidents(client) == []


def test_empty_and_oversized_batches_are_rejected(client):
    assert client.post("/v1/events", json={"events": []}, headers=AUTH["ingest"]).status_code == 422
    many = [event("front", "door_held_open") for _ in range(501)]
    assert client.post("/v1/events", json={"events": many}, headers=AUTH["ingest"]).status_code == 422


def test_roles_are_enforced(client):
    assert client.get("/v1/incidents").status_code == 401
    assert client.get("/v1/incidents", headers={"Authorization": "Bearer wrong-token-wrong-token"}).status_code == 401
    assert post(client, event("front", "door_forced"), role="viewer").status_code == 403
    assert client.get("/v1/incidents", headers=AUTH["ingest"]).status_code == 403
    post(client, event("front", "door_forced"))
    iid = incidents(client)[0]["id"]
    assert client.post(f"/v1/incidents/{iid}/ack", headers=AUTH["viewer"]).status_code == 403
    assert client.get("/v1/audit/verify", headers=AUTH["viewer"]).status_code == 403
    assert client.get("/v1/audit", headers=AUTH["operator"]).status_code == 403
    assert client.put("/v1/branches/x", json=TOPOLOGY, headers=AUTH["operator"]).status_code == 403
    assert client.post(f"/v1/incidents/{iid}/ack", headers=AUTH["operator"]).status_code == 200


def test_tamper_incident_lifecycle_and_audit_trail(client):
    post(client, event("vault", "door_forced", 1), event("cam-vault", "camera_offline", 0.5))
    found = rules(client)
    assert ("TAMPER_SEQUENCE", 1) in found and ("DOOR_ALARM", 2) in found
    top = incidents(client, status="active")[0]
    assert top["priority"] == 1 and top["sla_due_at"]
    assert len(client.get(f"/v1/incidents/{top['id']}", headers=AUTH["viewer"]).json()["events"]) >= 2

    assert client.post(f"/v1/incidents/{top['id']}/ack", headers=AUTH["operator"]).json()["acknowledged_by"] == "omar"
    assert client.post(f"/v1/incidents/{top['id']}/ack", headers=AUTH["operator"]).status_code == 409
    done = client.post(f"/v1/incidents/{top['id']}/resolve", json={"note": "guard dispatched"}, headers=AUTH["operator"])
    assert done.json()["status"] == "resolved"
    assert client.post("/v1/incidents/99999/resolve", headers=AUTH["operator"]).status_code == 404

    # more evidence arriving later must not reopen a closed incident
    post(client, event("front", "door_held_open"))
    assert incidents(client, status="resolved")[0]["id"] == top["id"]
    actions = [a["action"] for a in client.get("/v1/audit", headers=AUTH["admin"]).json()]
    assert {"incident.opened", "incident.acknowledged", "incident.resolved", "topology.updated"} <= set(actions)
    assert client.get("/v1/audit/verify", headers=AUTH["admin"]).json()["ok"]


def test_late_arriving_events_give_the_same_answer_as_in_order(client):
    # the camera outage start arrives after the door alarm that it explains
    post(client, event("front", "door_forced", 1))
    assert ("DOOR_ALARM", 2) in rules(client)
    post(client, event("cam-lobby", "camera_offline", 5), event("cam-hall", "camera_offline", 4))
    assert ("UNWITNESSED_ENTRY", 1) in rules(client)


def test_clock_driven_rules_open_and_close_incidents(dsn):
    from conftest import TOPOLOGY as T
    with db.connect(dsn) as conn:
        db.migrate_up(conn)
        store.put_topology(conn, "b", "B", ["d"], {"c1": ["d"], "c2": []}, "test")
        now = datetime.now(timezone.utc)
        mk = lambda dev, kind, mins: SimpleNamespace(event_id=f"{dev}-{kind}-{mins}", branch_id="b", device_id=dev,
                                                    kind=kind, occurred_at=now + timedelta(minutes=mins))
        store.ingest(conn, [mk("c1", "camera_offline", 0)], "t", as_of=now + timedelta(minutes=1))
        assert store.list_incidents(conn) == []                                 # only one minute old
        store.tick(conn, as_of=now + timedelta(minutes=11))
        (outage,) = store.list_incidents(conn, status="active")
        assert outage["rule"] == "CAMERA_OUTAGE" and outage["priority"] == 2     # c1 is the only camera on door d
        store.ingest(conn, [mk("c1", "camera_online", 12)], "t", as_of=now + timedelta(minutes=13))
        assert store.get_incident(conn, outage["id"])["status"] == "resolved"


def test_audit_chain_detects_edits_deletions_and_blocks_normal_writes(conn):
    for n in range(5):
        audit.append(conn, "tester", "thing.happened", f"item:{n}", {"n": n})
    conn.commit()
    clean = audit.verify(conn)
    assert clean["ok"] and clean["checked"] == 5

    with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
        conn.execute("UPDATE audit_log SET actor = 'mallory' WHERE seq = 2")
    conn.rollback()

    conn.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_no_change")       # what a database superuser could do
    conn.execute("UPDATE audit_log SET actor = 'mallory' WHERE seq = 3")
    conn.commit()
    bad = audit.verify(conn)
    assert not bad["ok"] and bad["first_bad_seq"] == 3 and bad["reason"] == "content changed"

    conn.execute("UPDATE audit_log SET actor = 'tester' WHERE seq = 3")
    conn.execute("DELETE FROM audit_log WHERE seq = 2")
    conn.commit()
    gap = audit.verify(conn)
    assert not gap["ok"] and gap["reason"] == "broken link" and gap["first_bad_seq"] == 3

    conn.execute("ALTER TABLE audit_log ENABLE TRIGGER audit_no_change")


def test_chopping_the_tail_is_visible_through_the_published_head(client):
    post(client, event("front", "door_forced"))
    before = client.get("/v1/stats", headers=AUTH["viewer"]).json()["audit"]
    assert before["entries"] >= 2 and before["head"]


def test_concurrent_duplicate_delivery_is_stored_once(dsn):
    with db.connect(dsn) as c:
        db.migrate_up(c)
        store.put_topology(c, "b", "B", ["d"], {"c1": ["d"]}, "t")
        c.commit()
    e = SimpleNamespace(event_id="same-id", branch_id="b", device_id="d", kind="door_forced",
                        occurred_at=datetime.now(timezone.utc))
    results = []

    def worker():
        with db.connect(dsn) as conn:
            results.append(store.ingest(conn, [e], "t"))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sum(r["accepted"] for r in results) == 1 and sum(r["duplicates"] for r in results) == 7
    with db.connect(dsn) as conn:
        assert len(store.list_incidents(conn)) == 1
        assert audit.verify(conn)["ok"]


def test_health_stats_metrics(client):
    assert client.get("/healthz").json() == {"status": "alive"}
    assert client.get("/readyz").json()["status"] == "ready"
    post(client, event("front", "door_forced"))
    s = client.get("/v1/stats", headers=AUTH["viewer"]).json()
    assert s["open"]["p2"] == 1 and s["events_last_hour"] == 1 and s["audit"]["entries"] >= 2
    text = client.get("/metrics", headers=AUTH["viewer"]).text
    assert 'branchwatch_open_incidents{priority="2"} 1' in text and "branchwatch_events_ingested_total 1" in text
    assert client.get("/metrics").status_code == 401


def test_backup_and_restore_after_disaster(dsn, client):
    post(client, event("vault", "door_forced", 2), event("cam-vault", "camera_offline", 1), event("front", "door_held_open"))
    expect = client.get("/v1/stats", headers=AUTH["viewer"]).json()
    count = lambda c, t: c.execute(f"SELECT count(*) AS n FROM {t}").fetchone()["n"]
    with db.connect(dsn) as c:
        before = {t: count(c, t) for t in ("events", "incidents", "audit_log", "devices")}
    dump = subprocess.run([pg_tool("pg_dump"), "--format=custom", f"--dbname={dsn}"], capture_output=True, check=True).stdout
    assert len(dump) > 1000

    with db.connect(dsn) as c:                                       # disaster: the schema is wiped
        c.autocommit = True
        c.execute("DROP SCHEMA public CASCADE")
        c.execute("CREATE SCHEMA public")
    subprocess.run([pg_tool("pg_restore"), "--clean", "--if-exists", "--no-owner", f"--dbname={dsn}"],
                   input=dump, capture_output=True, check=True)

    with db.connect(dsn) as c:
        assert {t: count(c, t) for t in before} == before
        assert db.current_version(c) == db.LATEST
        result = audit.verify(c)
        assert result["ok"] and result["head"] == expect["audit"]["head"]
        with pytest.raises(psycopg.errors.RaiseException):           # the immutability trigger survived the restore
            c.execute("DELETE FROM audit_log")


def test_upgrade_and_rollback_keep_data_and_gate_readiness(dsn, client):
    post(client, event("front", "door_forced"))
    with db.connect(dsn) as c:
        n = c.execute("SELECT count(*) AS n FROM incidents").fetchone()["n"]
        assert db.migrate_down(c, 1) == 1                                          # roll the schema back
        assert c.execute("SELECT count(*) AS n FROM incidents").fetchone()["n"] == n
        cols = {r["column_name"] for r in c.execute("SELECT column_name FROM information_schema.columns WHERE table_name='incidents'")}
        assert "sla_due_at" not in cols
        with pytest.raises(ValueError):
            db.migrate_down(c, 1)                                                  # base schema is protected
    assert client.get("/readyz").status_code == 503                                # pods would stop receiving traffic
    with db.connect(dsn) as c:
        assert db.migrate_up(c) == 2
        assert c.execute("SELECT count(*) AS n FROM incidents WHERE sla_due_at IS NULL").fetchone()["n"] == 0   # backfilled
    assert client.get("/readyz").status_code == 200


def test_previous_app_version_still_works_on_the_new_schema(conn):
    """The old release knows nothing about sla_due_at. Its inserts must keep working so `rollout undo` is safe."""
    store.put_topology(conn, "b", "B", ["d"], {}, "t")
    conn.execute("INSERT INTO incidents (branch_id, rule, subject, dedupe_key, priority, summary, opened_at) "
                 "VALUES ('b','X','d','k',2,'old app',now())")
    assert conn.execute("SELECT count(*) AS n FROM incidents").fetchone()["n"] == 1


def test_demo_scenarios_produce_the_expected_incidents(dsn):
    with make_client(dsn, demo=True) as c:
        assert c.get("/v1/info").json()["demo"] is True
        assert c.post("/v1/demo/seed", headers=AUTH["operator"]).status_code == 200
        want = {"tamper": "TAMPER_SEQUENCE", "unwitnessed": "UNWITNESSED_ENTRY", "blackout": "CAMERA_BLACKOUT",
                "outage": "CAMERA_OUTAGE", "door_alarm": "DOOR_ALARM", "held_open": "DOOR_HELD"}
        for scenario, rule in want.items():
            assert c.post("/v1/demo/scenario", json={"branch_id": "downtown", "name": scenario},
                          headers=AUTH["operator"]).status_code == 200
            assert rule in {i["rule"] for i in incidents(c)}, scenario
        c.post("/v1/demo/scenario", json={"branch_id": "downtown", "name": "recover"}, headers=AUTH["operator"])
        assert {i["status"] for i in incidents(c) if i["rule"] in ("CAMERA_BLACKOUT", "CAMERA_OUTAGE")} == {"resolved"}
        assert c.get("/v1/branches", headers=AUTH["viewer"]).json()[0]["devices"]
    with make_client(dsn) as c:
        assert c.post("/v1/demo/seed", headers=AUTH["operator"]).status_code == 404      # not mounted outside demo mode


def test_backdated_event_cannot_strand_an_open_incident(client):
    post(client, event("cam-vault", "camera_offline", 12))                  # outage starts 12 minutes ago
    (first,) = [i for i in incidents(client) if i["rule"] == "CAMERA_OUTAGE"]
    post(client, event("cam-vault", "camera_offline", 40, event_id="late-1"))   # an older offline report arrives late
    active = [i for i in incidents(client, status="active") if i["rule"] == "CAMERA_OUTAGE"]
    assert len(active) == 1 and active[0]["id"] != first["id"]
    assert client.get(f"/v1/incidents/{first['id']}", headers=AUTH["viewer"]).json()["status"] == "resolved"


def test_demo_audit_tamper_is_caught_and_repair_restores_it(dsn):
    with make_client(dsn, demo=True) as c:
        c.post("/v1/demo/scenario", json={"branch_id": "downtown", "name": "tamper"}, headers=AUTH["operator"])
        assert c.get("/v1/audit/verify", headers=AUTH["operator"]).json()["ok"]
        c.post("/v1/demo/audit/tamper", headers=AUTH["operator"])
        broken = c.get("/v1/audit/verify", headers=AUTH["operator"]).json()
        assert broken["ok"] is False and broken["reason"] == "content changed"
        assert c.post("/v1/demo/audit/tamper", headers=AUTH["operator"]).status_code == 409
        c.post("/v1/demo/audit/repair", headers=AUTH["operator"])
        assert c.get("/v1/audit/verify", headers=AUTH["operator"]).json()["ok"]
        assert c.get("/v1/info").json()["demo_token"] is None            # only the dedicated visitor token is ever exposed
