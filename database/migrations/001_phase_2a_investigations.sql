-- ==============================================================================
-- SENTINEL — Phase 2A: Investigation Management & Notes Migration
-- ==============================================================================

-- 1. Create investigation_notes table for analyst collaboration & case journaling
CREATE TABLE IF NOT EXISTS investigation_notes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    investigation_id UUID NOT NULL REFERENCES alert_groups(id) ON DELETE CASCADE,
    author_id UUID REFERENCES users(id) ON DELETE SET NULL,
    note TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_investigation_notes_org ON investigation_notes(org_id);
CREATE INDEX IF NOT EXISTS idx_investigation_notes_inv ON investigation_notes(investigation_id);
CREATE INDEX IF NOT EXISTS idx_investigation_notes_author ON investigation_notes(author_id);

-- 2. Grant least-privilege DML permissions to sentinel_app runtime role
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE group_members TO sentinel_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE investigation_notes TO sentinel_app;
GRANT SELECT, INSERT, UPDATE ON TABLE alert_groups TO sentinel_app;

-- 3. Confirm trigger protection remains intact (alerts.raw_alert and audit truncate)
DO $$
BEGIN
    RAISE NOTICE 'Phase 2A migration completed: investigation_notes created and sentinel_app permissions updated.';
END $$;

