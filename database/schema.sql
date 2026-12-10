-- ==============================================================================
-- SENTINEL — Phase 1.2: Hardened Database Schema & Role Isolation
-- Multi-Tenant Cybersecurity Alert Intelligence & Investigation Platform
-- ==============================================================================

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "vector";

-- ------------------------------------------------------------------------------
-- 1. Organizations (Multi-Tenant Root)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(100) UNIQUE NOT NULL,
    settings JSONB NOT NULL DEFAULT '{
        "email_integration_enabled": false,
        "strict_review_required": true,
        "retention_days": 365
    }'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ------------------------------------------------------------------------------
-- 2. Users (Authenticated Analysts, Administrators, Operators)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email VARCHAR(255) NOT NULL,
    canonical_email VARCHAR(255),
    username VARCHAR(50),
    date_of_birth DATE,
    hashed_password VARCHAR(255) NOT NULL,
    full_name VARCHAR(255) NOT NULL,
    role VARCHAR(50) NOT NULL DEFAULT 'analyst', -- admin, lead_analyst, analyst
    is_active BOOLEAN NOT NULL DEFAULT true,
    email_verified BOOLEAN NOT NULL DEFAULT true,
    email_verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_users_org_email UNIQUE(org_id, email)
);

CREATE INDEX IF NOT EXISTS idx_users_org ON users(org_id);
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_username_lower ON users (LOWER(username)) WHERE username IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_email_lower ON users (LOWER(email));
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_canonical_email ON users (canonical_email) WHERE canonical_email IS NOT NULL;

CREATE TABLE IF NOT EXISTS email_verifications (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email VARCHAR(255) NOT NULL,
    code_hash VARCHAR(64) NOT NULL,
    attempts INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 5,
    expires_at TIMESTAMPTZ NOT NULL,
    verified_at TIMESTAMPTZ,
    invalidated_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_email_verif_user ON email_verifications(user_id);
CREATE INDEX IF NOT EXISTS idx_email_verif_email ON email_verifications(LOWER(email));

-- ------------------------------------------------------------------------------
-- 3. CSV Imports (Lossless Raw File Batch Repository)
-- Invariant: raw_bytes preserves exact original uploaded bytes byte-for-byte.
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS csv_imports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    uploaded_by UUID REFERENCES users(id) ON DELETE SET NULL,
    filename VARCHAR(255) NOT NULL,
    file_hash_sha256 VARCHAR(64) NOT NULL,
    raw_bytes BYTEA NOT NULL,
    raw_content TEXT NOT NULL,
    file_size_bytes BIGINT NOT NULL DEFAULT 0,
    total_rows INT NOT NULL DEFAULT 0,
    ingested_count INT NOT NULL DEFAULT 0,
    duplicate_count INT NOT NULL DEFAULT 0,
    error_count INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_csv_imports_org ON csv_imports(org_id);
CREATE INDEX IF NOT EXISTS idx_csv_imports_hash ON csv_imports(org_id, file_hash_sha256);

-- ------------------------------------------------------------------------------
-- 4. Alerts (Core Security Events)
-- Invariant: raw_alert is immutable and protected by database triggers.
-- Invariant: status is never automatically set to harmless/dismissed.
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    batch_id UUID REFERENCES csv_imports(id) ON DELETE SET NULL,
    source_type VARCHAR(50) NOT NULL, -- SIEM_ALERT, EDR_ALERT, FIREWALL_ALERT, MANUAL_UPLOAD, EMAIL_REQUEST
    source_identifier VARCHAR(255) NOT NULL,
    event_type VARCHAR(100) NOT NULL,
    source_severity VARCHAR(50) NOT NULL, -- LOW, MEDIUM, HIGH, CRITICAL, UNKNOWN
    timestamp TIMESTAMPTZ NOT NULL, -- Event generation timestamp from source
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), -- Timestamp Sentinel received alert
    source_ip VARCHAR(45),
    destination_ip VARCHAR(45),
    hostname VARCHAR(255),
    username VARCHAR(255),
    device_info JSONB NOT NULL DEFAULT '{}'::jsonb,
    user_info JSONB NOT NULL DEFAULT '{}'::jsonb,
    raw_alert JSONB NOT NULL, -- Original verbatim alert payload (immutable)
    normalized_data JSONB NOT NULL, -- Standard schema representation
    dedup_fingerprint VARCHAR(64) NOT NULL, -- SHA-256 composite hash for deduplication
    status VARCHAR(50) NOT NULL DEFAULT 'PENDING_REVIEW', -- Must NEVER be automatically dismissed
    embedding vector(1536), -- Prepared for future semantic correlation
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alerts_org_id ON alerts(org_id);
CREATE INDEX IF NOT EXISTS idx_alerts_org_source ON alerts(org_id, source_type, source_identifier);
CREATE INDEX IF NOT EXISTS idx_alerts_org_fingerprint ON alerts(org_id, dedup_fingerprint);
CREATE INDEX IF NOT EXISTS idx_alerts_org_timestamp ON alerts(org_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_org_status ON alerts(org_id, status);
CREATE INDEX IF NOT EXISTS idx_alerts_org_severity ON alerts(org_id, source_severity);
CREATE INDEX IF NOT EXISTS idx_alerts_hostname ON alerts(org_id, hostname);
CREATE INDEX IF NOT EXISTS idx_alerts_source_ip ON alerts(org_id, source_ip);

-- ------------------------------------------------------------------------------
-- 5. Alert Groups (Investigations)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS alert_groups (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    status VARCHAR(50) NOT NULL DEFAULT 'OPEN', -- OPEN, IN_INVESTIGATION, ESCALATED, RESOLVED, CLOSED
    severity VARCHAR(50) NOT NULL DEFAULT 'MEDIUM',
    lead_analyst_id UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alert_groups_org ON alert_groups(org_id);
CREATE INDEX IF NOT EXISTS idx_alert_groups_status ON alert_groups(org_id, status);

-- ------------------------------------------------------------------------------
-- 6. Group Members (Alert to Investigation Mapping)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS group_members (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    group_id UUID NOT NULL REFERENCES alert_groups(id) ON DELETE CASCADE,
    alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    added_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    added_by UUID REFERENCES users(id) ON DELETE SET NULL,
    CONSTRAINT uq_group_alert UNIQUE(group_id, alert_id)
);

CREATE INDEX IF NOT EXISTS idx_group_members_group ON group_members(group_id);
CREATE INDEX IF NOT EXISTS idx_group_members_alert ON group_members(alert_id);

-- ------------------------------------------------------------------------------
-- 6b. Investigation Notes (Analyst Case Journaling & Collaboration)
-- ------------------------------------------------------------------------------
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

-- ------------------------------------------------------------------------------
-- 7. Correlation Results (Transparent Multi-Model Similarity Storage)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS correlation_results (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    correlated_alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    rule_name VARCHAR(100) NOT NULL,
    score NUMERIC(5,4) DEFAULT 0.0,
    status VARCHAR(50) NOT NULL DEFAULT 'CANDIDATE',
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_correlation_candidate_pair ON correlation_results (alert_id, correlated_alert_id, rule_name);
CREATE INDEX IF NOT EXISTS idx_corr_org ON correlation_results(org_id);
CREATE INDEX IF NOT EXISTS idx_correlation_source ON correlation_results(org_id, alert_id);
CREATE INDEX IF NOT EXISTS idx_correlation_target ON correlation_results(org_id, correlated_alert_id);

-- ------------------------------------------------------------------------------
-- 8. Analyst Actions (Transparent Human Decisions & Review Audit)
-- Invariant: append-only, protected by triggers.
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS analyst_actions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    analyst_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    action_type VARCHAR(50) NOT NULL, -- MERGE, SPLIT, REJECT, ESCALATE, COMMENT, STATUS_CHANGE
    target_type VARCHAR(50) NOT NULL, -- ALERT, ALERT_GROUP
    target_id UUID NOT NULL,
    rationale TEXT NOT NULL,
    previous_state JSONB,
    new_state JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_analyst_actions_org ON analyst_actions(org_id);
CREATE INDEX IF NOT EXISTS idx_analyst_actions_target ON analyst_actions(target_type, target_id);

-- ------------------------------------------------------------------------------
-- 9. Audit Logs (Append-Only Immutable Ledger)
-- Invariant: ON DELETE RESTRICT prevents organization cascade destruction of audit.
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    action VARCHAR(100) NOT NULL,
    resource_type VARCHAR(50) NOT NULL,
    resource_id VARCHAR(255) NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip_address VARCHAR(45),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_org_created ON audit_logs(org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_resource ON audit_logs(resource_type, resource_id);

-- ==============================================================================
-- DATABASE-LEVEL SECURITY TRIGGERS (IMMUTABILITY & ANTI-TAMPERING)
-- ==============================================================================

-- 1. Raw Alert Immutability Trigger
CREATE OR REPLACE FUNCTION prevent_raw_alert_mutation()
RETURNS TRIGGER AS $$
BEGIN
    IF OLD.raw_alert IS DISTINCT FROM NEW.raw_alert THEN
        RAISE EXCEPTION 'SECURITY ERROR: alerts.raw_alert is immutable and cannot be updated.';
    END IF;
    IF OLD.dedup_fingerprint IS DISTINCT FROM NEW.dedup_fingerprint THEN
        RAISE EXCEPTION 'SECURITY ERROR: alerts.dedup_fingerprint is immutable and cannot be updated.';
    END IF;
    IF OLD.source_identifier IS DISTINCT FROM NEW.source_identifier THEN
        RAISE EXCEPTION 'SECURITY ERROR: alerts.source_identifier is immutable and cannot be updated.';
    END IF;
    IF OLD.org_id IS DISTINCT FROM NEW.org_id THEN
        RAISE EXCEPTION 'SECURITY ERROR: alerts.org_id cannot be modified across tenant boundaries.';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_prevent_raw_alert_mutation ON alerts;
CREATE TRIGGER trg_prevent_raw_alert_mutation
BEFORE UPDATE ON alerts
FOR EACH ROW
EXECUTE FUNCTION prevent_raw_alert_mutation();

-- 2. Audit Logs Append-Only Trigger (Row-Level UPDATE / DELETE)
CREATE OR REPLACE FUNCTION prevent_audit_log_tampering()
RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'SECURITY ERROR: audit_logs entries are immutable and cannot be updated.';
    ELSIF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'SECURITY ERROR: audit_logs entries are append-only and cannot be deleted.';
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_logs_append_only ON audit_logs;
CREATE TRIGGER trg_audit_logs_append_only
BEFORE UPDATE OR DELETE ON audit_logs
FOR EACH ROW
EXECUTE FUNCTION prevent_audit_log_tampering();

-- 3. Analyst Actions Append-Only Trigger (Row-Level UPDATE / DELETE)
CREATE OR REPLACE FUNCTION prevent_analyst_action_tampering()
RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'SECURITY ERROR: analyst_actions entries are immutable and cannot be updated.';
    ELSIF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'SECURITY ERROR: analyst_actions entries are append-only and cannot be deleted.';
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_analyst_actions_append_only ON analyst_actions;
CREATE TRIGGER trg_analyst_actions_append_only
BEFORE UPDATE OR DELETE ON analyst_actions
FOR EACH ROW
EXECUTE FUNCTION prevent_analyst_action_tampering();

-- 4. Statement-Level TRUNCATE Protection
CREATE OR REPLACE FUNCTION prevent_table_truncate()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'SECURITY ERROR: % is append-only and cannot be truncated.', TG_TABLE_NAME;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_logs_prevent_truncate ON audit_logs;
CREATE TRIGGER trg_audit_logs_prevent_truncate
BEFORE TRUNCATE ON audit_logs
FOR EACH STATEMENT EXECUTE FUNCTION prevent_table_truncate();

DROP TRIGGER IF EXISTS trg_analyst_actions_prevent_truncate ON analyst_actions;
CREATE TRIGGER trg_analyst_actions_prevent_truncate
BEFORE TRUNCATE ON analyst_actions
FOR EACH STATEMENT EXECUTE FUNCTION prevent_table_truncate();

DROP TRIGGER IF EXISTS trg_alerts_prevent_truncate ON alerts;
CREATE TRIGGER trg_alerts_prevent_truncate
BEFORE TRUNCATE ON alerts
FOR EACH STATEMENT EXECUTE FUNCTION prevent_table_truncate();

-- ==============================================================================
-- LEAST-PRIVILEGE APPLICATION RUNTIME ROLE PROVISIONING
-- ==============================================================================
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_app') THEN
        CREATE ROLE sentinel_app WITH LOGIN PASSWORD 'SentinelAppRuntimeSecret2026!';
    ELSE
        ALTER ROLE sentinel_app WITH LOGIN PASSWORD 'SentinelAppRuntimeSecret2026!';
    END IF;
END
$$;

-- Enforce least privilege on sentinel_app role
ALTER ROLE sentinel_app NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
REVOKE ALL ON DATABASE sentinel FROM sentinel_app;
GRANT CONNECT ON DATABASE sentinel TO sentinel_app;
GRANT USAGE ON SCHEMA public TO sentinel_app;

-- Grant DML privileges on application entities (least privilege)
GRANT SELECT, INSERT, UPDATE ON TABLE organizations, users, email_verifications, alerts, alert_groups, csv_imports TO sentinel_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE group_members, investigation_notes, correlation_results TO sentinel_app;

-- Grant strictly append-only (SELECT, INSERT) on audit tables (NO UPDATE, NO DELETE)
GRANT SELECT, INSERT ON TABLE audit_logs, analyst_actions TO sentinel_app;

-- Grant sequence access
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sentinel_app;

-- Explicitly revoke all DDL and TRUNCATE capabilities from the runtime application
REVOKE TRUNCATE ON ALL TABLES IN SCHEMA public FROM sentinel_app;
REVOKE CREATE ON SCHEMA public FROM sentinel_app;
