-- ==============================================================================
-- SENTINEL — Phase 1.2: Seed Data
-- ==============================================================================

-- 1. Default Organization
INSERT INTO organizations (id, name, slug, settings)
VALUES (
    '00000000-0000-0000-0000-000000000001',
    'Sentinel SOC Operations',
    'sentinel-soc',
    '{"email_integration_enabled": false, "strict_review_required": true}'::jsonb
)
ON CONFLICT (id) DO NOTHING;

-- 2. Default Administrator / Lead Analyst
-- Credentials: analyst@sentinel.local / SentinelAdmin123!
INSERT INTO users (id, org_id, email, hashed_password, full_name, role, is_active)
VALUES (
    '00000000-0000-0000-0000-000000000002',
    '00000000-0000-0000-0000-000000000001',
    'analyst@sentinel.local',
    '$2b$12$Zoq9y6beho/xmJ2IGPztteybwN8RIa5u4JwS3S.3RNDroytTUYeaW',
    'Primary SOC Analyst (Admin)',
    'admin',
    true
)
ON CONFLICT (id) DO UPDATE SET
    hashed_password = EXCLUDED.hashed_password,
    role = EXCLUDED.role;

-- 3. Standard Non-Admin Analyst (Least Privilege Role Verification)
-- Credentials: analyst_standard@sentinel.local / SentinelAnalyst123!
INSERT INTO users (id, org_id, email, hashed_password, full_name, role, is_active)
VALUES (
    '00000000-0000-0000-0000-000000000004',
    '00000000-0000-0000-0000-000000000001',
    'analyst_standard@sentinel.local',
    '$2b$12$7vr8Rys6nM.QQ6cSyu/QyedA40RTqR9N5nA2ajquFEObAf4DrsOHq',
    'Junior SOC Analyst',
    'analyst',
    true
)
ON CONFLICT (id) DO UPDATE SET
    hashed_password = EXCLUDED.hashed_password,
    role = EXCLUDED.role;

-- 4. Initial Baseline Investigation Group
INSERT INTO alert_groups (id, org_id, title, description, status, severity, lead_analyst_id)
VALUES (
    '00000000-0000-0000-0000-000000000003',
    '00000000-0000-0000-0000-000000000001',
    'INC-2026-001: Lateral Movement & Suspicious Execution Pattern',
    'Correlated endpoint detections and credential anomalies across finance subnet.',
    'IN_INVESTIGATION',
    'HIGH',
    '00000000-0000-0000-0000-000000000002'
)
ON CONFLICT (id) DO NOTHING;
