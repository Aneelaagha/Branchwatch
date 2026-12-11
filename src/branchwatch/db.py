"""Connection pool and versioned, reversible migrations."""
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

MIGRATIONS = Path(__file__).parent / "migrations"
LOCK = 7000


def make_pool(dsn: str, max_size: int = 10) -> ConnectionPool:
    return ConnectionPool(dsn, min_size=1, max_size=max_size, open=True, timeout=10,
                          kwargs={"row_factory": dict_row})


def connect(dsn: str) -> psycopg.Connection:
    return psycopg.connect(dsn, row_factory=dict_row)


def _available() -> list[tuple[int, str]]:
    return sorted((int(p.name.split("_", 1)[0]), p.name[:-4]) for p in MIGRATIONS.glob("[0-9]*_*.sql")
                  if not p.name.endswith(".down.sql"))


LATEST = max(v for v, _ in _available())


def current_version(conn) -> int:
    conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations ("
                 "version int PRIMARY KEY, name text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())")
    return conn.execute("SELECT coalesce(max(version), 0) AS v FROM schema_migrations").fetchone()["v"]


def migrate_up(conn, target: int | None = None) -> int:
    target = LATEST if target is None else target
    with conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK,))   # safe with many replicas starting at once
        have = current_version(conn)
        for version, name in _available():
            if have < version <= target:
                conn.execute((MIGRATIONS / f"{name}.sql").read_text())
                conn.execute("INSERT INTO schema_migrations (version, name) VALUES (%s, %s)", (version, name))
    return current_version(conn)


def migrate_down(conn, steps: int = 1, allow_zero: bool = False) -> int:
    with conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK,))
        have = current_version(conn)
        if have - steps < 1 and not allow_zero:
            raise ValueError("refusing to drop the base schema (pass allow_zero=True to destroy all data)")
        for version, name in reversed(_available()):
            if version <= have and steps > 0:
                conn.execute((MIGRATIONS / f"{name}.down.sql").read_text())
                conn.execute("DELETE FROM schema_migrations WHERE version = %s", (version,))
                steps -= 1
    return current_version(conn)
