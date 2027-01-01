-- Run timelines and the run list's planned check filter by payload->>'run_id'.
-- The unique run.end index is partial and cannot serve either lookup, so the
-- append-only ledger needs a general (tenant, run, seq) index.
CREATE INDEX IF NOT EXISTS audit_events_tenant_run_idx
    ON audit_events (tenant_id, (payload->>'run_id'), seq);
