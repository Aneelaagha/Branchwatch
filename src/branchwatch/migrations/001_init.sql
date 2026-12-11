CREATE TABLE branches (id text PRIMARY KEY, name text NOT NULL);

CREATE TABLE devices (
  branch_id text NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
  id        text NOT NULL,
  kind      text NOT NULL CHECK (kind IN ('door', 'camera')),
  covers    text[] NOT NULL DEFAULT '{}',          -- cameras: the doors they watch
  PRIMARY KEY (branch_id, id)
);

CREATE TABLE events (
  seq         bigserial PRIMARY KEY,
  event_id    text NOT NULL UNIQUE,                -- source-supplied idempotency key
  branch_id   text NOT NULL REFERENCES branches(id),
  device_id   text NOT NULL,
  kind        text NOT NULL CHECK (kind IN ('door_forced','door_held_open','camera_offline','camera_online')),
  occurred_at timestamptz NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX events_branch_time ON events (branch_id, occurred_at);

CREATE TABLE incidents (
  id              bigserial PRIMARY KEY,
  branch_id       text NOT NULL REFERENCES branches(id),
  rule            text NOT NULL,
  subject         text NOT NULL,
  dedupe_key      text NOT NULL,
  priority        int  NOT NULL CHECK (priority BETWEEN 1 AND 4),
  status          text NOT NULL DEFAULT 'open' CHECK (status IN ('open','acknowledged','resolved')),
  summary         text NOT NULL,
  opened_at       timestamptz NOT NULL,
  updated_at      timestamptz NOT NULL DEFAULT now(),
  resolved_at     timestamptz,
  acknowledged_by text,
  resolution_note text,
  UNIQUE (branch_id, rule, dedupe_key)
);
CREATE INDEX incidents_queue ON incidents (status, priority, opened_at);

CREATE TABLE incident_events (
  incident_id bigint NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  event_seq   bigint NOT NULL REFERENCES events(seq),
  PRIMARY KEY (incident_id, event_seq)
);

-- Append-only, hash-chained audit trail.
CREATE TABLE audit_log (
  seq       bigserial PRIMARY KEY,
  at        timestamptz NOT NULL,
  actor     text NOT NULL,
  action    text NOT NULL,
  subject   text NOT NULL,
  detail    jsonb NOT NULL DEFAULT '{}',
  prev_hash text NOT NULL,
  hash      text NOT NULL
);
CREATE FUNCTION audit_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'audit_log is append-only'; END $$;
CREATE TRIGGER audit_no_change BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_immutable();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_immutable();
