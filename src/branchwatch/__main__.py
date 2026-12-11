import argparse
import logging
import os
import sys
from pathlib import Path


def main(argv=None):
    p = argparse.ArgumentParser(prog="branchwatch")
    sub = p.add_subparsers(dest="cmd", required=True)
    serve = sub.add_parser("serve", help="run the API")
    serve.add_argument("--host", default="0.0.0.0")
    serve.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8000")))
    mig = sub.add_parser("migrate", help="apply or roll back schema migrations")
    mig.add_argument("direction", choices=["up", "down", "status"])
    mig.add_argument("--steps", type=int, default=1)
    sub.add_parser("verify-audit", help="check the audit hash chain; exit 1 if it is broken")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

    embedded = None
    if os.environ.get("BRANCHWATCH_EMBEDDED_PG") == "1":       # single-container demo: bundled PostgreSQL, data not durable
        import pixeltable_pgserver
        embedded = pixeltable_pgserver.get_server(Path(os.environ.get("BRANCHWATCH_PGDATA", "/tmp/branchwatch-pg")))
        os.environ["BRANCHWATCH_DSN"] = embedded.get_uri()

    from . import audit, db
    from .config import Settings

    if args.cmd == "serve":
        import uvicorn
        from .api import create_app
        uvicorn.run(create_app(Settings.from_env()), host=args.host, port=args.port, log_config=None)
        return 0
    dsn = os.environ.get("BRANCHWATCH_DSN") or sys.exit("BRANCHWATCH_DSN is required")
    with db.connect(dsn) as conn:
        if args.cmd == "migrate":
            if args.direction == "status":
                print(f"schema {db.current_version(conn)} (latest {db.LATEST})")
            elif args.direction == "up":
                print(f"schema now {db.migrate_up(conn)}")
            else:
                print(f"schema now {db.migrate_down(conn, args.steps)}")
        else:
            result = audit.verify(conn)
            print(result)
            return 0 if result["ok"] else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
