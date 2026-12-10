-- ==============================================================================
-- SENTINEL — Phase 2B: Deterministic Correlation Engine Migration
-- ==============================================================================

-- 1. Ensure correlation_results has status column for candidate lifecycle
ALTER TABLE correlation_results 
ADD COLUMN IF NOT EXISTS status VARCHAR(50) NOT NULL DEFAULT 'CANDIDATE';

-- 2. Add composite indices and unique constraint to prevent duplicate candidate pairs per rule
CREATE UNIQUE INDEX IF NOT EXISTS uq_correlation_candidate_pair 
ON correlation_results (alert_id, correlated_alert_id, rule_name);

CREATE INDEX IF NOT EXISTS idx_correlation_source 
ON correlation_results (org_id, alert_id);

CREATE INDEX IF NOT EXISTS idx_correlation_target 
ON correlation_results (org_id, correlated_alert_id);

-- 3. Grant DML permissions including DELETE to sentinel_app for re-evaluation cleanup
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE correlation_results TO sentinel_app;

DO $$
BEGIN
    RAISE NOTICE 'Phase 2B migration completed: correlation_results updated with status, unique index, and sentinel_app permissions.';
END $$;

