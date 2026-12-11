# BranchWatch

Security monitoring for bank-branch style sites. Door alarms and camera outages arrive as events, and a
correlation engine turns them into **prioritised incidents** with SLAs. Every incident change is written to a
**tamper-evident audit log** (a SHA-256 hash chain), and the service ships with Kubernetes manifests, a systemd unit,
a Zabbix template, backups and a tested rollback path.

    devices/gateways --POST /v1/events--> API (FastAPI) --> PostgreSQL
                                            |  correlation engine (pure, order-independent)
                                            |  incidents + SLA   audit_log (hash chain, append-only trigger)
    Zabbix --GET /v1/stats, /readyz, /healthz--^        dashboard (/) for operators

## What the engine decides

| Rule | Priority | Fires when |
|---|---|---|
| `UNWITNESSED_ENTRY` | P1 | A door is forced while **every camera covering it is offline** |
| `TAMPER_SEQUENCE` | P1 | A door alarm, then a camera goes offline within 5 minutes |
| `REPEATED_DOOR_ALARM` | P2, P1 at 3+ | The same door is forced repeatedly within 10 minutes |
| `CAMERA_BLACKOUT` | P2, P1 after 15 min | Half or more of a branch's cameras are offline at once |
| `DOOR_ALARM` | P2 | A door is forced and a camera is recording (or no camera covers it) |
| `CAMERA_OUTAGE` | P3, P2 if it leaves a door with no coverage | One camera offline 10+ minutes |
| `DOOR_HELD` | P3 | A door is held open |

SLA: P1 5 min, P2 15, P3 60, P4 240. Outage and blackout incidents close themselves when the condition clears; the rest need a human.

Design properties (all covered by tests): the engine recomputes from event history, so **late or out-of-order events give the
same answer**; events carry an idempotency key, so **replays and concurrent duplicates are stored once**; a resolved incident
is never reopened; a back-dated event that moves an outage's start closes the stale incident instead of stranding it.

## Run it

**Demo, one command, no database to install** (sample data, bundled PostgreSQL, data lost on restart):

    pip install -e '.[demo]'
    BRANCHWATCH_DEMO=1 BRANCHWATCH_EMBEDDED_PG=1 BRANCHWATCH_DEV=1 python -m branchwatch serve
    # open http://localhost:8000 and use the scenario buttons

Or `docker build -f Dockerfile.demo -t branchwatch-demo . && docker run -p 8000:8000 branchwatch-demo`. This image has a
visitor token built in, so it is for demos only.

**Real database:**

    export BRANCHWATCH_DSN=postgresql://user:pass@host/branchwatch
    export BRANCHWATCH_TOKENS='<ingest-token-16+chars>:ingest:gateway,<operator-token>:operator:soc,<admin-token>:admin:ada'
    python -m branchwatch migrate up && python -m branchwatch serve

Roles: `ingest` (devices post events), `viewer` (read), `operator` (acknowledge, resolve, verify audit), `admin` (topology, audit log).

    curl -X POST localhost:8000/v1/events -H "Authorization: Bearer $INGEST" -H 'Content-Type: application/json' \
      -d '{"events":[{"event_id":"gw1-0001","branch_id":"downtown","device_id":"front","kind":"door_forced","occurred_at":"2026-01-01T12:00:00Z"}]}'

## Deploy

**Kubernetes** (`deploy/k8s`): namespace with the `restricted` pod-security level, a 2-replica API with startup/liveness/readiness
probes (`/healthz` never touches the database, `/readyz` checks the database and schema version), a PostgreSQL StatefulSet on a
PVC, a nightly `pg_dump` CronJob onto its own PVC, default-deny NetworkPolicies, a PodDisruptionBudget, and RBAC with read-only and
operator roles that cannot read Secrets.

    docker build -t branchwatch:1.0.0 .            # kind: kind load docker-image branchwatch:1.0.0
    kubectl apply -f deploy/k8s/00-namespace.yaml
    kubectl -n branchwatch create secret generic branchwatch-secrets \
      --from-literal=POSTGRES_PASSWORD=... --from-literal=BRANCHWATCH_DSN=postgresql://branchwatch:...@postgres:5432/branchwatch \
      --from-literal=BRANCHWATCH_TOKENS='...:ingest:gateway,...:operator:soc'
    kubectl apply -k deploy/k8s

**Linux** (`deploy/systemd`): hardened unit that runs `migrate up` before start and connects over the local socket with peer auth (no database password on disk).

**Zabbix** (`deploy/zabbix/branchwatch_template.yaml`): import the template, set `{$BRANCHWATCH.URL}` and `{$BRANCHWATCH.TOKEN}` (a viewer token).
Triggers: critical incident open, SLA breach, not ready, not responding, no stats, no events for an hour, and **audit log shrank**
(a chain cannot show that rows were cut off its end, so the published entry count is watched from outside).

## Operations runbook

**Backup / restore** (`deploy/backup`, or the CronJob): dumps are custom-format and read back with `pg_restore --list` before they count.
Restore replaces the database, re-applies migrations, then runs `branchwatch verify-audit`, which exits non-zero if the chain is broken.
Test: wipe the schema, restore, and confirm row counts and the audit head hash are identical.

**Upgrade and rollback:** migrations are numbered, reversible and additive (`002` adds a nullable column), so the *previous image keeps
working on the new schema*. Roll back a bad release with `kubectl rollout undo deployment/branchwatch`. Only roll the schema back
(`branchwatch migrate down`) if you must; the new image's `/readyz` then fails and Kubernetes stops sending it traffic.

## Tests

    pip install -e '.[test]' && pytest -v           # 62 tests; starts a real PostgreSQL automatically (set BRANCHWATCH_TEST_DSN to use your own)

Covers every correlation rule, order independence, auth roles, validation, idempotency and concurrency, the incident lifecycle,
audit tamper detection (edit, delete, blocked UPDATE), backup then disaster then restore, migration rollback and roll-forward,
old-app/new-schema compatibility, and the deployment files (schema validation against the Kubernetes API plus security assertions).

## Limits

- Not yet run on a real cluster or against a real Zabbix server. The manifests and template are validated statically only.
- The hash chain detects edits and deletions in the middle of the log. Cutting rows off the end is caught only through the externally watched entry count.
- No rate limiting or TLS in the app: put it behind an ingress or reverse proxy. Tokens are static; rotate by redeploying.
- Branch topology (which camera covers which door) is configured by hand; the events are simulated, not from real hardware.
