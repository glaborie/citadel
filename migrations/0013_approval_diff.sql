-- The change an approver is being asked to approve (ADR-009, #90).
--
-- `open_remediation_pr` names a branch; the console showed only the arguments.
-- The operator now asks GitHub for the branch comparison and the row carries
-- the result, so the approver reads the diff a reviewer would see. `diff_error`
-- is the reason there is no diff, and it is displayed: a failure never falls
-- back to showing the arguments as if they were the change.
--
-- Rows written before this migration have neither, and the console says so.

ALTER TABLE approval_requests
    ADD COLUMN IF NOT EXISTS diff text,
    ADD COLUMN IF NOT EXISTS diff_error text;

COMMENT ON COLUMN approval_requests.diff IS
    'The bounded unified diff GitHub returned for the approval''s base...head, or NULL.';
COMMENT ON COLUMN approval_requests.diff_error IS
    'Why no diff could be produced; shown instead of falling back to arguments.';
