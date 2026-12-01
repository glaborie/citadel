-- ADR-030 decision 3: a cached row names both the alias the run asked for and
-- the concrete model the endpoint reported. The partition keys on the concrete
-- model, so the alias is provenance for readers, not a lookup component.
--
-- Existing rows keep '' : they were written before the alias was recorded, and
-- they are unreachable anyway because the partition moved from v2 to v3.

ALTER TABLE cache_entries
    ADD COLUMN IF NOT EXISTS model_alias text NOT NULL DEFAULT '';

COMMENT ON COLUMN cache_entries.model_alias IS
    'The OmniRoute alias the run requested; answer_model is the model that answered.';
