# SENTINEL REST API Specification (Phase 1)

Base URL: `http://localhost:8000/api`

Interactive API Docs:
- Swagger UI: `http://localhost:8000/api/docs`
- ReDoc: `http://localhost:8000/api/redoc`
- OpenAPI JSON: `http://localhost:8000/api/openapi.json`

All requests respect the `X-Organization-ID` header for tenant isolation. If omitted in Phase 1, requests default to `00000000-0000-0000-0000-000000000001`.

---

## 1. System Endpoints

### `GET /api/health`
Checks health of Sentinel backend, PostgreSQL database, and Redis cache.

**Response (200 OK):**
```json
{
  "status": "healthy",
  "version": "1.0.0-phase1",
  "database": "healthy",
  "redis": "healthy",
  "timestamp": "2026-11-13T22:30:00Z"
}
```

---

## 2. Ingestion Endpoints

### `POST /api/alerts/ingest`
Ingests a single raw security alert from SIEM, EDR, Firewall, or Manual source.

**Request Headers:**
- `Content-Type: application/json`
- `X-Organization-ID: <UUID>` (optional, defaults to primary org)

**Request Body (Example):**
```json
{
  "source_type": "SIEM_ALERT",
  "source_identifier": "SIEM-EVT-90412",
  "event_type": "AUTHENTICATION_FAILURE",
  "source_severity": "MEDIUM",
  "timestamp": "2026-11-13T22:14:05Z",
  "source_ip": "192.168.1.105",
  "destination_ip": "10.0.0.5",
  "hostname": "DC01.corp.internal",
  "username": "jdoe",
  "device_info": { "os": "Windows Server 2022" },
  "user_info": { "department": "Engineering" },
  "raw_details": { "event_id": 4625, "failure_reason": "Bad password" }
}
```

**Response (201 Created):**
```json
{
  "id": "c1f10bc4-8392-4a0f-90e1-791db7541f92",
  "org_id": "00000000-0000-0000-0000-000000000001",
  "source_type": "SIEM_ALERT",
  "source_identifier": "SIEM-EVT-90412",
  "event_type": "AUTHENTICATION_FAILURE",
  "source_severity": "MEDIUM",
  "timestamp": "2026-11-13T22:14:05Z",
  "ingested_at": "2026-11-13T22:14:06.128450Z",
  "source_ip": "192.168.1.105",
  "destination_ip": "10.0.0.5",
  "hostname": "DC01.corp.internal",
  "username": "jdoe",
  "device_info": { "os": "Windows Server 2022" },
  "user_info": { "department": "Engineering" },
  "raw_alert": { ... },
  "normalized_data": {
    "schema_version": "1.0",
    "normalized_severity": "MEDIUM",
    ...
  },
  "dedup_fingerprint": "a7b8c9d0...",
  "status": "PENDING_REVIEW",
  "created_at": "2026-11-13T22:14:06.128450Z",
  "updated_at": "2026-11-13T22:14:06.128450Z"
}
```

**Error Responses:**
- `409 Conflict`: Duplicate alert detected with same source type & identifier.
- `422 Unprocessable Content`: Schema validation failure (missing mandatory fields or invalid source type).

---

### `POST /api/alerts/import/csv`
Bulk imports alerts formatted as CSV.

**Request Headers:**
- `Content-Type: text/plain` or multipart form file `file`
- `X-Organization-ID: <UUID>`

**Response (200 OK):**
```json
{
  "total_rows": 4,
  "ingested": 4,
  "duplicates": 0,
  "errors": []
}
```

---

## 3. Alert Retrieval Endpoints

### `GET /api/alerts`
Lists paginated security alerts with optional filtering and search.

**Query Parameters:**
- `source_type`: Filter by `SIEM_ALERT`, `EDR_ALERT`, `FIREWALL_ALERT`, `MANUAL_UPLOAD`, `EMAIL_REQUEST`
- `severity`: Filter by `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`
- `status`: Filter by review status (e.g. `PENDING_REVIEW`)
- `event_type`: Partial match on event type
- `search`: Search across hostname, IP, username, or identifier
- `limit`: Number of items (default 50, max 200)
- `offset`: Offset index (default 0)

**Response (200 OK):**
```json
{
  "items": [ ... ],
  "total": 42,
  "limit": 50,
  "offset": 0
}
```

---

### `GET /api/alerts/{alert_id}`
Retrieves an individual alert by UUID, scoped strictly to the authenticated organization.

**Response (200 OK):**
Full `AlertResponse` object.

**Error Responses:**
- `404 Not Found`: Alert not found or owned by a different organization (tenant boundary).

---

## 4. Operational Metrics

### `GET /api/overview`
Retrieves the 4 core Phase 1 metrics for the security overview dashboard:
1. `total_alerts_received`
2. `investigation_groups_count`
3. `alerts_requiring_review`
4. `recent_investigations`

**Response (200 OK):**
```json
{
  "total_alerts_received": 5,
  "investigation_groups_count": 1,
  "alerts_requiring_review": 5,
  "recent_investigations": [
    {
      "id": "00000000-0000-0000-0000-000000000003",
      "title": "INC-2026-001: Lateral Movement & Suspicious Execution Pattern",
      "status": "IN_INVESTIGATION",
      "severity": "HIGH",
      "member_count": 0,
      "created_at": "...",
      "updated_at": "..."
    }
  ]
}
```

## 5. Investigation Endpoints (Phase 2A)

### `GET /api/investigations`
Lists investigations for the authenticated tenant with pagination, filtering, and search.
- **Query Parameters**: `status`, `severity`, `lead_analyst_id`, `search`, `limit`, `offset`.

### `POST /api/investigations`
Creates a new investigation incident container.
- **Request Body**: `title`, `description`, `severity`, `lead_analyst_id`, `alert_ids`.

### `GET /api/investigations/{id}`
Returns complete investigation details including linked alerts, analyst notes, assigned lead analyst, and audit history.

### `PATCH /api/investigations/{id}/status`
Transitions the investigation status (`OPEN`, `IN_INVESTIGATION`, `ESCALATED`, `RESOLVED`, `CLOSED`). Requires rationale.

### `PATCH /api/investigations/{id}/assign`
Reassigns the lead analyst for the investigation.

### `POST /api/investigations/{id}/alerts`
Links alerts to the investigation without mutating raw evidence. Validates tenant ownership for all alert IDs.

### `DELETE /api/investigations/{id}/alerts/{alert_id}`
Unlinks an alert from an investigation. Preserves original raw alert record intact.

### `POST /api/investigations/{id}/notes`
Appends an analyst note to the case journal.

### `POST /api/investigations/merge`
Merges a source investigation into a target investigation, transferring memberships and marking the source as `MERGED`.

### `POST /api/investigations/{id}/split`
Splits designated alerts from the source investigation into a newly created investigation.

