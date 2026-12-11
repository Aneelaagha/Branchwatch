-- Additive on purpose: the previous app version keeps working against this schema (safe image rollback).
ALTER TABLE incidents ADD COLUMN sla_due_at timestamptz;
UPDATE incidents SET sla_due_at = opened_at +
  (CASE priority WHEN 1 THEN 5 WHEN 2 THEN 15 WHEN 3 THEN 60 ELSE 240 END) * interval '1 minute';
CREATE INDEX incidents_sla ON incidents (sla_due_at) WHERE status <> 'resolved';
