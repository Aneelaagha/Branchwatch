"""HTTP API. Roles: ingest (devices push events), viewer < operator < admin."""
import functools
import hmac
import json
import logging
import threading
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Literal

import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field, StringConstraints, field_validator

from . import audit, db, store
from .config import Settings

log = logging.getLogger("branchwatch")
Ident = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._:-]{1,64}$")]
VERSION = "1.0.0"
VIEW, OPER, ADMIN, INGEST = ({"viewer", "operator", "admin"}, {"operator", "admin"}, {"admin"}, {"ingest", "admin"})


class EventIn(BaseModel):
    event_id: Ident
    branch_id: Ident
    device_id: Ident
    kind: Literal["door_forced", "door_held_open", "camera_offline", "camera_online"]
    occurred_at: datetime

    @field_validator("occurred_at")
    @classmethod
    def sane_time(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("occurred_at needs a timezone offset, e.g. 2026-01-01T12:00:00Z")
        now = datetime.now(timezone.utc)
        if v > now + timedelta(minutes=5):
            raise ValueError("occurred_at is in the future")
        if v < now - timedelta(days=7):
            raise ValueError("occurred_at is older than 7 days")
        return v


class EventBatch(BaseModel):
    events: list[EventIn] = Field(min_length=1, max_length=500)


class CameraIn(BaseModel):
    id: Ident
    covers: list[Ident] = []


class TopologyIn(BaseModel):
    name: Annotated[str, StringConstraints(min_length=1, max_length=100)]
    doors: list[Ident] = []
    cameras: list[CameraIn] = []


class NoteIn(BaseModel):
    note: Annotated[str, StringConstraints(max_length=500)] = ""


class ScenarioIn(BaseModel):
    branch_id: Ident
    name: Literal["door_alarm", "tamper", "unwitnessed", "blackout", "outage", "held_open", "recover"]


def create_app(settings: Settings, pool=None) -> FastAPI:
    pool = pool or db.make_pool(settings.dsn)
    stop = threading.Event()
    counters = {"ingested": 0, "duplicates": 0}

    def ticker():
        while not stop.wait(settings.tick_seconds):
            try:
                with pool.connection() as conn:
                    store.tick(conn)
            except Exception:
                log.exception("tick failed")

    @asynccontextmanager
    async def lifespan(app):
        if settings.auto_migrate:
            with pool.connection() as conn:
                db.migrate_up(conn)
        if settings.demo:                                    # a demo with an empty dashboard is no demo
            from .demo import SEED
            with pool.connection() as conn:
                if not conn.execute("SELECT 1 FROM branches LIMIT 1").fetchone():
                    for bid, spec in SEED.items():
                        store.put_topology(conn, bid, spec["name"], spec["doors"], spec["cameras"], "demo")
        thread = threading.Thread(target=ticker, daemon=True, name="ticker")
        thread.start()
        yield
        stop.set()
        pool.close()

    app = FastAPI(title="BranchWatch", version=VERSION, lifespan=lifespan, docs_url="/docs" if settings.demo else None,
                  redoc_url=None, openapi_url="/openapi.json" if settings.demo else None)
    app.state.pool, app.state.settings = pool, settings

    # ---- plumbing ---------------------------------------------------------------------------
    @app.middleware("http")
    async def wrap(request: Request, call_next):
        rid, started = request.headers.get("x-request-id") or uuid.uuid4().hex[:12], time.monotonic()
        try:
            response = await call_next(request)
        except Exception:
            log.exception("unhandled error rid=%s", rid)
            response = Response(json.dumps({"error": "internal error", "request_id": rid}), 500, media_type="application/json")
        response.headers.update({"X-Request-ID": rid, "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                                 "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                                            "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"})
        if not request.url.path.startswith(("/healthz", "/readyz")):
            log.info(json.dumps({"rid": rid, "method": request.method, "path": request.url.path,
                                 "status": response.status_code, "ms": round((time.monotonic() - started) * 1000, 1)}))
        return response

    @app.exception_handler(psycopg.OperationalError)
    async def db_down(request, exc):
        return Response(json.dumps({"error": "database unavailable"}), 503, media_type="application/json")

    def guard(allowed: set):
        def dependency(authorization: Annotated[str | None, Header()] = None) -> str:
            scheme, _, token = (authorization or "").partition(" ")
            found = None
            for known, (role, name) in settings.tokens.items():       # compare against every token, no early exit
                if hmac.compare_digest(known.encode(), token.encode()) and scheme.lower() == "bearer":
                    found = (role, name)
            if not found:
                raise HTTPException(401, "missing or invalid token", headers={"WWW-Authenticate": "Bearer"})
            if found[0] not in allowed:
                raise HTTPException(403, "this token's role cannot do that")
            return found[1]
        return dependency

    def domain_errors(fn):
        @functools.wraps(fn)
        def run(*a, **kw):
            try:
                return fn(*a, **kw)
            except store.ValidationFailed as e:
                raise HTTPException(422, str(e))
            except store.Conflict as e:
                raise HTTPException(409, str(e))
            except store.NotFound as e:
                raise HTTPException(404, str(e))
        return run

    # ---- ops endpoints ----------------------------------------------------------------------
    @app.get("/healthz")
    def healthz():
        return {"status": "alive"}

    @app.get("/readyz")
    def readyz(response: Response):
        try:
            with pool.connection() as conn:
                version = db.current_version(conn)
        except Exception:
            response.status_code = 503
            return {"status": "database unavailable"}
        if version != db.LATEST:
            response.status_code = 503
            return {"status": f"schema {version}, app needs {db.LATEST}"}
        return {"status": "ready", "schema": version}

    @app.get("/v1/info")
    def info():
        visitor = next((t for t, (r, n) in settings.tokens.items() if settings.demo and (r, n) == ("operator", "visitor")), None)
        return {"name": "BranchWatch", "version": VERSION, "demo": settings.demo, "schema": db.LATEST,
                "demo_token": visitor}

    @app.get("/v1/stats")
    def stats(_: str = Depends(guard(VIEW))):
        with pool.connection() as conn:
            return store.stats(conn)

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics(_: str = Depends(guard(VIEW))):
        with pool.connection() as conn:
            s = store.stats(conn)
        lines = ["# TYPE branchwatch_open_incidents gauge"]
        lines += [f'branchwatch_open_incidents{{priority="{p[1:]}"}} {n}' for p, n in s["open"].items()]
        lines += ["# TYPE branchwatch_overdue_incidents gauge", f"branchwatch_overdue_incidents {s['overdue']}",
                  "# TYPE branchwatch_audit_entries gauge", f"branchwatch_audit_entries {s['audit']['entries']}",
                  "# TYPE branchwatch_events_ingested_total counter", f"branchwatch_events_ingested_total {counters['ingested']}",
                  "# TYPE branchwatch_events_duplicate_total counter", f"branchwatch_events_duplicate_total {counters['duplicates']}"]
        return "\n".join(lines) + "\n"

    # ---- events and incidents ---------------------------------------------------------------
    @app.post("/v1/events")
    @domain_errors
    def post_events(batch: EventBatch, who: str = Depends(guard(INGEST))):
        with pool.connection() as conn:
            result = store.ingest(conn, batch.events, who)
        counters["ingested"] += result["accepted"]
        counters["duplicates"] += result["duplicates"]
        return result

    @app.get("/v1/incidents")
    def incidents(status: Literal["active", "open", "acknowledged", "resolved"] | None = None,
                  branch: Ident | None = None, limit: Annotated[int, Query(ge=1, le=500)] = 100,
                  _: str = Depends(guard(VIEW))):
        with pool.connection() as conn:
            return store.list_incidents(conn, status, branch, limit)

    @app.get("/v1/incidents/{incident_id}")
    @domain_errors
    def incident(incident_id: int, _: str = Depends(guard(VIEW))):
        with pool.connection() as conn:
            return store.get_incident(conn, incident_id)

    @app.post("/v1/incidents/{incident_id}/ack")
    @domain_errors
    def ack(incident_id: int, body: NoteIn = NoteIn(), who: str = Depends(guard(OPER))):
        with pool.connection() as conn:
            return store.acknowledge(conn, incident_id, who, body.note)

    @app.post("/v1/incidents/{incident_id}/resolve")
    @domain_errors
    def resolve(incident_id: int, body: NoteIn = NoteIn(), who: str = Depends(guard(OPER))):
        with pool.connection() as conn:
            return store.resolve(conn, incident_id, who, body.note)

    @app.get("/v1/branches")
    def branches(_: str = Depends(guard(VIEW))):
        with pool.connection() as conn:
            return store.branch_overview(conn)

    @app.put("/v1/branches/{branch_id}")
    @domain_errors
    def put_branch(branch_id: Ident, body: TopologyIn, who: str = Depends(guard(ADMIN))):
        with pool.connection() as conn:
            store.put_topology(conn, branch_id, body.name, body.doors, {c.id: c.covers for c in body.cameras}, who)
        return {"ok": True}

    # ---- audit ------------------------------------------------------------------------------
    @app.get("/v1/audit/verify")
    def verify_audit(_: str = Depends(guard(OPER))):
        with pool.connection() as conn:
            return audit.verify(conn)

    @app.get("/v1/audit")
    def audit_tail(limit: Annotated[int, Query(ge=1, le=500)] = 50, _: str = Depends(guard(ADMIN))):
        with pool.connection() as conn:
            return conn.execute("SELECT seq, at, actor, action, subject, detail, hash FROM audit_log "
                                "ORDER BY seq DESC LIMIT %s", (limit,)).fetchall()

    # ---- demo mode --------------------------------------------------------------------------
    if settings.demo:
        from .demo import SEED, scenario_events

        @app.post("/v1/demo/seed")
        def demo_seed(who: str = Depends(guard(OPER))):
            with pool.connection() as conn:
                for bid, spec in SEED.items():
                    store.put_topology(conn, bid, spec["name"], spec["doors"], spec["cameras"], who)
            return {"ok": True, "branches": list(SEED)}

        @app.post("/v1/demo/scenario")
        @domain_errors
        def demo_scenario(body: ScenarioIn, who: str = Depends(guard(OPER))):
            with pool.connection() as conn:
                topo = store.load_topology(conn, body.branch_id)
                if topo is None:
                    raise store.ValidationFailed(f"unknown branch {body.branch_id}; seed the demo first")
                events = [EventIn(**e) for e in scenario_events(body.branch_id, body.name, topo)]
                return store.ingest(conn, events, f"demo:{who}") if events else {"accepted": 0, "duplicates": 0}

        tampered = {}

        @app.post("/v1/demo/audit/tamper")
        def demo_tamper(_: str = Depends(guard(OPER))):
            """Simulates an attacker with database superuser rights editing history. Reversible."""
            with pool.connection() as conn:
                row = conn.execute("SELECT seq, actor FROM audit_log ORDER BY seq OFFSET (SELECT count(*)/2 FROM audit_log) LIMIT 1").fetchone()
                if row is None:
                    raise HTTPException(409, "no audit entries yet")
                if tampered:
                    raise HTTPException(409, "already tampered; repair first")
                conn.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_no_change")
                conn.execute("UPDATE audit_log SET actor = 'mallory' WHERE seq = %s", (row["seq"],))
                conn.execute("ALTER TABLE audit_log ENABLE TRIGGER audit_no_change")
                tampered.update(seq=row["seq"], actor=row["actor"])
            return {"edited_seq": row["seq"]}

        @app.post("/v1/demo/audit/repair")
        def demo_repair(_: str = Depends(guard(OPER))):
            with pool.connection() as conn:
                if tampered:
                    conn.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_no_change")
                    conn.execute("UPDATE audit_log SET actor = %s WHERE seq = %s", (tampered["actor"], tampered["seq"]))
                    conn.execute("ALTER TABLE audit_log ENABLE TRIGGER audit_no_change")
                    tampered.clear()
            return {"ok": True}

    # ---- dashboard --------------------------------------------------------------------------
    page = Path(__file__).parent / "web" / "index.html"

    @app.get("/", include_in_schema=False)
    def dashboard():
        return FileResponse(page, headers={"Cache-Control": "no-cache"})

    return app
