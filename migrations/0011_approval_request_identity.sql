-- A pending call is one parked child workflow, not one per (run, tool).
--
-- 0006 assumed one child per (run, tool), but every task-run step gets its own
-- child (#161). A run that proposed restart_service, was denied and proposed it
-- again parked a second child, whose INSERT collided with the first row: the
-- retry never appeared in the console and could never be decided (#244). The
-- parked child's runtime id is the real identity; it carries run, step and tool.
--
-- Rows written before 0008 have no workflow id, and the API already refused to
-- resume one (`409 approval recorded no workflow to resume`). Nobody can decide
-- them, so they are removed rather than left to fail the new constraint.

DELETE FROM approval_requests WHERE workflow_id = '';

ALTER TABLE approval_requests DROP CONSTRAINT IF EXISTS approval_requests_once;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'approval_requests_workflow_once'
    ) THEN
        ALTER TABLE approval_requests
            ADD CONSTRAINT approval_requests_workflow_once UNIQUE (workflow_id);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'approval_requests_workflow_not_empty'
    ) THEN
        ALTER TABLE approval_requests
            ADD CONSTRAINT approval_requests_workflow_not_empty CHECK (workflow_id <> '');
    END IF;
END $$;
