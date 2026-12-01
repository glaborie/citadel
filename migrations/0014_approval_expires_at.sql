-- #245: the approval deadline becomes a column, not a number each process reads
-- from its own environment. The workflow's timer and this value are written from
-- the same per-call TTL, and the console and API compare against it on the
-- database clock instead of their own constants.
ALTER TABLE approval_requests ADD COLUMN IF NOT EXISTS expires_at timestamptz;

-- Rows written before this column existed carried the deployment default (ADR-009
-- fixes it at five minutes). Backfilling from `created_at` keeps the console's
-- view of an old row exactly what it was, rather than inventing a new deadline.
UPDATE approval_requests
   SET expires_at = created_at + interval '300 seconds'
 WHERE expires_at IS NULL;

ALTER TABLE approval_requests ALTER COLUMN expires_at SET NOT NULL;
-- The insert always states the deadline; this default only keeps a future writer
-- from inserting a row with none.
ALTER TABLE approval_requests
    ALTER COLUMN expires_at SET DEFAULT (now() + interval '300 seconds');
