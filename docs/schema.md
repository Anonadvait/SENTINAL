# SENTINEL Database Schema (Phase 1)

Database Engine: **PostgreSQL 16** with **pgvector**

All schemas are initialized via `database/schema.sql`.

---

## 1. Table Definitions

### 1.1 `organizations`
Multi-tenant root container.
- `id`: UUID (Primary Key, default `gen_random_uuid()`)
- `name`: VARCHAR(255), Not Null
- `slug`: VARCHAR(100), Unique, Not Null
- `settings`: JSONB, Not Null (default: email_integration_enabled: false)
- `created_at`: TIMESTAMPTZ, Not Null
- `updated_at`: TIMESTAMPTZ, Not Null

### 1.2 `users`
Analysts, investigators, and SOC personnel.
- `id`: UUID (Primary Key)
- `org_id`: UUID (Foreign Key -> `organizations.id` ON DELETE CASCADE)
- `email`: VARCHAR(255), Not Null
- `full_name`: VARCHAR(255), Not Null
- `role`: VARCHAR(50), Not Null (default: `analyst`)
- `is_active`: BOOLEAN, Not Null (default: `true`)
- `created_at`: TIMESTAMPTZ, Not Null
- `updated_at`: TIMESTAMPTZ, Not Null
- *Constraint*: `UNIQUE(org_id, email)`

### 1.3 `alerts`
Core security event telemetry repository.
- `id`: UUID (Primary Key)
- `org_id`: UUID (Foreign Key -> `organizations.id` ON DELETE CASCADE)
- `source_type`: VARCHAR(50) (`SIEM_ALERT`, `EDR_ALERT`, `FIREWALL_ALERT`, `MANUAL_UPLOAD`, `EMAIL_REQUEST`)
- `source_identifier`: VARCHAR(255), Not Null (Identifier assigned at source)
- `event_type`: VARCHAR(100), Not Null (e.g. `AUTHENTICATION_FAILURE`)
- `source_severity`: VARCHAR(50), Not Null (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, etc.)
- `timestamp`: TIMESTAMPTZ, Not Null (Time event occurred at source)
- `ingested_at`: TIMESTAMPTZ, Not Null (Time received by Sentinel)
- `source_ip`: VARCHAR(45), Nullable
- `destination_ip`: VARCHAR(45), Nullable
- `hostname`: VARCHAR(255), Nullable
- `username`: VARCHAR(255), Nullable
- `device_info`: JSONB, Not Null (default `{}`)
- `user_info`: JSONB, Not Null (default `{}`)
- `raw_alert`: JSONB, Not Null (**IMMUTABLE VERBATIM RAW PAYLOAD**)
- `normalized_data`: JSONB, Not Null (**STANDARDIZED SENTINEL SCHEMA**)
- `dedup_fingerprint`: VARCHAR(64), Not Null (SHA-256 hash for deduplication)
- `status`: VARCHAR(50), Not Null (default `PENDING_REVIEW` — never auto-dismissed)
- `embedding`: `vector(1536)` (Nullable, pgvector enabled for semantic search)
- `created_at`: TIMESTAMPTZ, Not Null
- `updated_at`: TIMESTAMPTZ, Not Null

### 1.4 `alert_groups`
Investigation containers grouping correlated alerts.
- `id`: UUID (Primary Key)
- `org_id`: UUID (Foreign Key -> `organizations.id`)
- `title`: VARCHAR(255), Not Null
- `description`: TEXT, Nullable
- `status`: VARCHAR(50), Not Null (`OPEN`, `IN_INVESTIGATION`, `ESCALATED`, `CLOSED`)
- `severity`: VARCHAR(50), Not Null (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
- `lead_analyst_id`: UUID (Foreign Key -> `users.id` ON DELETE SET NULL)
- `created_at`: TIMESTAMPTZ, Not Null
- `updated_at`: TIMESTAMPTZ, Not Null

### 1.5 `group_members`
Association table between investigation groups and alerts.
- `group_id`: UUID (Foreign Key -> `alert_groups.id` ON DELETE CASCADE)
- `alert_id`: UUID (Foreign Key -> `alerts.id` ON DELETE CASCADE)
- `added_at`: TIMESTAMPTZ, Not Null
- `added_by`: UUID (Foreign Key -> `users.id` ON DELETE SET NULL)
- `reason`: TEXT, Nullable
- *Primary Key*: `(group_id, alert_id)`

### 1.6 `correlation_results`
Transparent correlation links between pairs of alerts.
- `id`: UUID (Primary Key)
- `org_id`: UUID (Foreign Key -> `organizations.id`)
- `alert_id`: UUID (Foreign Key -> `alerts.id`)
- `correlated_alert_id`: UUID (Foreign Key -> `alerts.id`)
- `rule_name`: VARCHAR(100), Not Null
- `score`: NUMERIC(5, 4), Nullable
- `details`: JSONB, Not Null
- `created_at`: TIMESTAMPTZ, Not Null

### 1.7 `analyst_actions`
Full audit trail of all manual decisions and triage activities.
- `id`: UUID (Primary Key)
- `org_id`: UUID (Foreign Key -> `organizations.id`)
- `user_id`: UUID (Foreign Key -> `users.id` ON DELETE SET NULL)
- `target_type`: VARCHAR(50), Not Null (`ALERT`, `ALERT_GROUP`)
- `target_id`: UUID, Not Null
- `action_type`: VARCHAR(100), Not Null (`ASSIGN`, `STATUS_CHANGE`, `NOTE_ADDED`, etc.)
- `reason`: TEXT, Not Null
- `metadata`: JSONB, Not Null
- `created_at`: TIMESTAMPTZ, Not Null

### 1.8 `audit_logs`
System-wide immutable operation log.
- `id`: UUID (Primary Key)
- `org_id`: UUID (Foreign Key -> `organizations.id`)
- `user_id`: UUID (Nullable)
- `action`: VARCHAR(100), Not Null (`ALERT_INGESTED`, `ALERT_ACCESSED`, etc.)
- `resource_type`: VARCHAR(50), Not Null
- `resource_id`: VARCHAR(255), Not Null
- `ip_address`: VARCHAR(45), Nullable
- `payload`: JSONB, Not Null
- `created_at`: TIMESTAMPTZ, Not Null

