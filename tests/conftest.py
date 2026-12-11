import os
import shutil
import subprocess
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from branchwatch import db
from branchwatch.api import create_app
from branchwatch.config import Settings

TOKENS = {"ingest-token-0123456789": ("ingest", "gateway"), "viewer-token-0123456789": ("viewer", "vera"),
          "operator-token-012345678": ("operator", "omar"), "admin-token-0123456789a": ("admin", "ada")}
AUTH = {role: {"Authorization": f"Bearer {tok}"} for tok, (role, _) in TOKENS.items()}
TOPOLOGY = {"name": "Downtown", "doors": ["front", "back", "vault"],
            "cameras": [{"id": "cam-lobby", "covers": ["front"]}, {"id": "cam-hall", "covers": ["front", "back"]},
                        {"id": "cam-vault", "covers": ["vault"]}]}


def _with_db(uri: str, name: str) -> str:
    head, _, query = uri.partition("?")
    return head.rsplit("/", 1)[0] + f"/{name}" + (f"?{query}" if query else "")


@pytest.fixture(scope="session")
def admin_dsn():
    external = os.environ.get("BRANCHWATCH_TEST_DSN")
    if external:
        yield external
        return
    import pixeltable_pgserver
    server = pixeltable_pgserver.get_server(tempfile.mkdtemp(prefix="bwpg"))
    yield server.get_uri()
    server.cleanup()


@pytest.fixture
def dsn(admin_dsn):
    name = "t_" + uuid.uuid4().hex[:10]
    with db.connect(admin_dsn) as c:
        c.autocommit = True
        c.execute(f'CREATE DATABASE "{name}"')
    yield _with_db(admin_dsn, name)
    with db.connect(admin_dsn) as c:
        c.autocommit = True
        c.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.fixture
def conn(dsn):
    with db.connect(dsn) as c:
        db.migrate_up(c)
        yield c


def make_client(dsn, **kw):
    settings = Settings(dsn=dsn, tokens=TOKENS, tick_seconds=3600, **kw)
    return TestClient(create_app(settings))


@pytest.fixture
def client(dsn):
    with make_client(dsn) as c:
        assert c.put("/v1/branches/downtown", json=TOPOLOGY, headers=AUTH["admin"]).status_code == 200
        yield c


def when(minutes_ago: float = 0) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).isoformat()


def event(device, kind, minutes_ago=0, branch="downtown", event_id=None):
    return {"event_id": event_id or uuid.uuid4().hex[:16], "branch_id": branch, "device_id": device,
            "kind": kind, "occurred_at": when(minutes_ago)}


def post(client, *events, role="ingest"):
    return client.post("/v1/events", json={"events": list(events)}, headers=AUTH[role])


def incidents(client, **params):
    return client.get("/v1/incidents", params=params, headers=AUTH["viewer"]).json()


def pg_tool(name: str) -> str:
    try:
        import pixeltable_pgserver
        bundled = Path(pixeltable_pgserver.__file__).parent / "pginstall" / "bin" / name
        if bundled.exists():
            return str(bundled)
    except ImportError:
        pass
    return shutil.which(name) or pytest.skip(f"{name} not installed")
