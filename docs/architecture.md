# SENTINEL Architecture & Design System (Phase 1)

## 1. System Overview

SENTINEL is a cybersecurity alert intelligence and investigation management platform designed for security analysts, incident responders, and SOC operators.

Phase 1 establishes the foundational infrastructure, ingestion pipelines, database schemas, and a minimalist web interface for managing security telemetry.

```
                     +---------------------------------------+
                     |          External Sources             |
                     |  (SIEM, EDR, Firewalls, CSV, Manual)  |
                     +---------------------------------------+
                                         |
                                         | REST / Ingestion Payload
                                         v
+-----------------------+     +--------------------------------------+
|   Next.js Frontend    | <-> |          FastAPI Backend             |
| (Typography-Focused,  |     |   (Validation, Normalization,        |
|  Restrained Palette,  |     |    Deduplication & Audit Logger)     |
|  Zero AI-Gauges)      |     +--------------------------------------+
+-----------------------+             |                    |
                                      | Async Queries      | Task Broker (Ready)
                                      v                    v
                             +-------------------+  +--------------+
                             | PostgreSQL 16     |  | Redis 7      |
                             |  + pgvector       |  | (Queue Ready)|
                             +-------------------+  +--------------+
```

---

## 2. Absolute Product Invariants

These architectural constraints are enforced in code and database schemas:

1. **Minimalist Typography-Focused UI**:
   - Strictly no decorative shields, cyber skull icons, robot graphics, or AI-themed illustrations.
   - No glowing gradients, neon borders, or distracting animations.
   - No AI confidence meters, certainty percentages, or probabilistic gauges.
   - Restrained neutral palette (`#09090b` dark background, crisp `#222226` borders, high-contrast typography).

2. **Verbatim Raw Alert Immutability**:
   - The original raw alert payload is stored verbatim in the `raw_alert` JSONB column.
   - Normalization writes to a separate `normalized_data` column and typed relational fields.
   - The raw payload is never mutated, redacted, or overwritten.

3. **Zero Automated Dismissal**:
   - All ingested alerts default to review status (`PENDING_REVIEW`).
   - No automated pipeline or background worker is permitted to classify an alert as harmless or dismiss it without human analyst evaluation.

4. **Optional Email Integration (Disabled by Default)**:
   - Email ingestion is deactivated by default.
   - Sentinel will never query or inspect email inboxes without explicit, verified user authorization.

5. **Strict Multi-Tenant Isolation**:
   - Every entity is owned by an `org_id` foreign key referencing `organizations`.
   - All queries and deduplication checks are partitioned per-organization.
   - Cross-tenant access is rejected with HTTP 404 / 403.

6. **Deterministic Deduplication**:
   - Ingestion computes a deterministic SHA-256 fingerprint:
     `sha256(f"{org_id}:{source_type}:{source_identifier}".encode())`
   - Re-ingesting an existing alert within the same organization returns `HTTP 409 Conflict` with `DUPLICATE_ALERT`.

7. **Full Auditability**:
   - All alert ingestions and analyst actions produce non-repudiable audit records in `audit_logs` and `analyst_actions`.

---

## 3. Technology Stack

- **Frontend**: Next.js 14 (App Router), React 18, TypeScript, Tailwind CSS.
- **Backend**: Python 3.12, FastAPI, SQLAlchemy 2.0 (AsyncIO), asyncpg, Pydantic v2.
- **Database**: PostgreSQL 16 with `pgvector` extension (prepared for future semantic correlation).
- **Task Broker / Cache**: Redis 7 Alpine.
- **Containerization**: Docker Compose with multi-stage builds.

---

## 4. Phase 2: Investigation Management Architecture (Phase 2A)

Phase 2A introduces the core investigation container and collaborative case workspace architecture:

```
+-----------------------------------------------------------------------------------+
|                            Investigation Management                               |
+-----------------------------------------------------------------------------------+
|  +-----------------------------------------------------------------------------+  |
|  |                             AlertGroup Entity                               |  |
|  |  (id, org_id, title, description, status, severity, lead_analyst_id,        |  |
|  |   created_at, updated_at)                                                   |  |
|  +-----------------------------------------------------------------------------+  |
|               |                                  |                  |             |
|               v                                  v                  v             |
|  +--------------------------+      +--------------------+  +-------------------+  |
|  |       GroupMember        |      | InvestigationNote  |  |   AnalystAction   |  |
|  | (group_id, alert_id,     |      | (id, org_id,       |  | (id, org_id,      |  |
|  |  added_at, added_by,     |      |  investigation_id, |  |  action_type,     |  |
|  |  reason)                 |      |  author_id, note,  |  |  target_type,     |  |
|  +--------------------------+      |  timestamps)       |  |  target_id,       |  |
|               |                    +--------------------+  |  reason, history) |  |
|               v                                            +-------------------+  |
|  +--------------------------+                                                     |
|  |       Alert Entity       |  <- Invariant: unlinking alerts from investigations  |
|  | (raw_alert immutable)    |     NEVER mutates or deletes original alert evidence |
|  +--------------------------+                                                     |
+-----------------------------------------------------------------------------------+
```

### 4.1 Investigation Entities & Constraints
1. **`alert_groups`**: High-level investigation incident containers holding correlated security telemetry.
   - Statuses: `OPEN`, `IN_INVESTIGATION`, `ESCALATED`, `RESOLVED`, `CLOSED`, `MERGED`.
   - Severities: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.
2. **`group_members`**: Association mapping linking alerts to investigations with reason tracking.
   - **Evidence Preservation Invariant**: Adding, removing, merging, or splitting alerts operates solely on `group_members`; raw alert records in `alerts` are never mutated, redacted, or deleted.
3. **`investigation_notes`**: Collaborative case timeline and journal entries written by authorized analysts.
4. **`analyst_actions`**: Transparent, non-repudiable ledger of all analyst decisions (`CREATE`, `STATUS_CHANGE`, `ASSIGN`, `ALERT_ADDED`, `ALERT_REMOVED`, `COMMENT`, `MERGE`, `SPLIT`).

### 4.2 Investigation REST API Contract
- `GET /api/investigations`: Paginated listing with filtering by status, severity, lead analyst, search term.
- `POST /api/investigations`: Create new investigation with optional initial alerts.
- `GET /api/investigations/{id}`: Detailed investigation view including alerts, notes, assigned analyst, and decision history.
- `PATCH /api/investigations/{id}/status`: Transition status with mandatory rationale logging.
- `PATCH /api/investigations/{id}/assign`: Reassign lead analyst with validation.
- `POST /api/investigations/{id}/alerts`: Associate tenant alerts to investigation.
- `DELETE /api/investigations/{id}/alerts/{alert_id}`: Unlink alert without touching raw evidence.
- `POST /api/investigations/{id}/notes`: Append analyst collaboration note.
- `POST /api/investigations/merge`: Merge source into target investigation, transfer memberships, mark source `MERGED`.
- `POST /api/investigations/{id}/split`: Split selected alerts into a newly initialized investigation.

