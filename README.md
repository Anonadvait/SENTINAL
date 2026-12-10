# SENTINEL — Phase 1: Project Foundation

**SENTINEL** is a cybersecurity alert intelligence and investigation management platform designed for security analysts, incident responders, and SOC operations.

Phase 1 establishes the production-grade foundation: multi-tenant database schemas with `pgvector`, an alert ingestion and normalization engine, structured audit logging, a FastAPI REST API, and a minimalist Next.js dashboard.

---

## Absolute Product Invariants

These architectural constraints are enforced throughout the codebase:

1. **Minimalist UI**: Typography-focused, restrained neutral palette. No decorative shield symbols, cyber illustrations, robot graphics, or AI-themed decorations.
2. **No Unnecessary Visualizations**: No glowing animations, radial meters, or cyber-style charts.
3. **No AI Confidence Gauges**: No AI certainty percentages or confidence gauges anywhere in the interface.
4. **Email Disabled by Default**: Inbound email integration is optional and deactivated by default. Inboxes are never accessed without explicit user authorization.
5. **Zero Automated Dismissal**: Alerts are never automatically classified as harmless or dismissed. All alerts enter the queue as `PENDING_REVIEW`.
6. **Verbatim Raw Alert Preservation**: The original raw alert payload is stored immutably in `raw_alert`. Normalization never mutates or overwrites raw data.
7. **Transparent & Auditable**: All analyst-facing actions and ingestions generate permanent records in `audit_logs` and `analyst_actions`.
8. **Strict Multi-Tenant Isolation**: Every resource belongs to an organization (`org_id`). Cross-tenant access is strictly denied.

---

## Monorepo Project Structure

```
sentinel/
├── backend/                  # FastAPI application & ingestion pipeline
│   ├── app/
│   │   ├── api/              # REST routes (health, alerts, overview)
│   │   ├── core/             # Structured logging, exception handling
│   │   ├── models/           # SQLAlchemy models (alerts, organizations, etc.)
│   │   ├── schemas/          # Pydantic schemas (ingestion, normalization)
│   │   ├── services/         # Normalization, deduplication, CSV importer
│   │   ├── config.py         # App configuration
│   │   ├── database.py       # Async engine & session management
│   │   └── main.py           # Application entrypoint & middleware
│   ├── tests/                # Automated pytest suite (16 tests)
│   ├── Dockerfile            # Production backend Docker container
│   ├── pyproject.toml        # Pytest & build configuration
│   └── requirements.txt      # Python dependencies
├── frontend/                 # Next.js TypeScript web application
│   ├── src/
│   │   ├── app/
│   │   │   ├── alerts/       # Security alerts browser & JSON inspector
│   │   │   ├── investigations/ # Investigations placeholder & groups list
│   │   │   ├── reports/      # Compliance & reports placeholder
│   │   │   ├── settings/     # Multi-tenant policies & email controls
│   │   │   ├── layout.tsx    # Root layout & typographic navigation
│   │   │   ├── page.tsx      # Overview dashboard (4 core metrics)
│   │   │   └── globals.css   # Neutral minimal styling (no gradients)
│   │   ├── components/       # MetricCard, Navigation, AlertDetailModal, IngestModal
│   │   └── lib/              # API client and TypeScript definitions
│   ├── Dockerfile            # Production frontend Docker container
│   ├── next.config.mjs       # Next.js standalone build configuration
│   ├── package.json          # Frontend dependencies
│   └── tailwind.config.ts    # Custom neutral color palette
├── database/                 # Database initialization & migrations
│   ├── schema.sql            # Full PostgreSQL DDL (8 tables + pgvector)
│   ├── seed.sql              # Seed tenant organization & analyst user
│   └── init.sql              # Database container initialization entrypoint
├── infrastructure/           # Infrastructure configurations
│   └── redis/
│       └── redis.conf        # Production Redis configuration
├── sample-data/              # Realistic sample telemetry payloads
│   ├── failed_auth.json      # SIEM: Active Directory authentication failure
│   ├── powershell_exec.json  # EDR: Suspicious encoded PowerShell execution
│   ├── unusual_dns.json      # Firewall: High-entropy DNS tunneling query
│   ├── multi_failed_logins.json # SIEM: Gateway brute force threshold
│   ├── suspicious_network.json  # Firewall: Outbound connection to C2 port
│   └── sample_alerts.csv     # Bulk CSV format alert import
├── docs/                     # Architecture, schema, and API documentation
│   ├── architecture.md       # Invariants, pipeline flow, and constraints
│   ├── schema.md             # Detailed database table dictionary
│   └── api.md                # REST API endpoint reference
├── docker-compose.yml        # Multi-container orchestration (DB, Redis, API, UI)
└── README.md                 # Setup and execution guide
```

---

## Database Schema (PostgreSQL + pgvector)

SENTINEL Phase 1 creates 8 relational tables:

1. `organizations` — Multi-tenant root entity with per-tenant settings.
2. `users` — Analysts and SOC operators scoped by organization.
3. `alerts` — Immutable verbatim `raw_alert`, structured `normalized_data`, SHA-256 deduplication fingerprint, and `vector(1536)` embedding slot.
4. `alert_groups` — Incident containers for grouped security alerts.
5. `group_members` — Association table between investigation groups and alerts.
6. `correlation_results` — Transparent rule-based match links between alerts.
7. `analyst_actions` — Full audit trail of analyst assignments, notes, and actions.
8. `audit_logs` — System-wide immutable record of ingestion and access events.

---

## Quickstart: Running via Docker Compose

To launch the full stack (PostgreSQL + pgvector, Redis, FastAPI Backend, Next.js Frontend):

```bash
docker compose up -d --build
```

Services will be accessible at:
- **Frontend Dashboard**: [http://localhost:3000](http://localhost:3000)
- **Backend API**: [http://localhost:8000](http://localhost:8000)
- **API Documentation (Swagger)**: [http://localhost:8000/api/docs](http://localhost:8000/api/docs)
- **PostgreSQL**: `localhost:5432` (`user: sentinel`, `password: sentinel`, `database: sentinel`)
- **Redis**: `localhost:6379`

To view logs:
```bash
docker compose logs -f backend
```

To shut down:
```bash
docker compose down
```

---

## Local Development Setup

### 1. Database & Redis Services
Start PostgreSQL and Redis in the background:
```bash
docker compose up -d db redis
```

### 2. Backend Setup
```bash
cd backend

# Create virtual environment using uv or python
uv venv .venv --python 3.12
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Run backend development server
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

### 3. Frontend Setup
```bash
cd frontend

# Install dependencies
npm install

# Run frontend development server
npm run dev
```
Open [http://localhost:3000](http://localhost:3000) in your browser.

---

## Running Automated Tests

Run the complete pytest test suite covering all Phase 1 requirements:

```bash
# From workspace root
python -m pytest backend/tests -v
```

### Covered Test Cases:
- **Alert Ingestion**: Ingestion of all 5 sample security events (Failed Auth, Suspicious PowerShell, Unusual DNS, Multi-Failed Logins, Suspicious Network).
- **Invalid Alert Rejection**: Rejection of malformed payloads, missing required identifiers, invalid source types, and unparseable timestamps (HTTP 422).
- **Alert Retrieval**: Listing, filtering by source/severity, searching, and individual alert retrieval (HTTP 200).
- **Duplicate Ingestion Handling**: Rejection of duplicate alerts within the same tenant using deterministic SHA-256 fingerprinting (HTTP 409 Conflict).
- **Raw Alert Preservation**: Verification that original raw vendor telemetry is preserved verbatim without key modification, mutation, or loss.
- **Tenant Isolation**: Verification that alerts belonging to Organization A cannot be retrieved by Organization B (HTTP 404).
- **CSV Bulk Import**: Verification of CSV ingestion parsing and duplicate reporting.
- **System Health**: Health check of backend, PostgreSQL, and Redis (HTTP 200).

---

## Alert Ingestion Pipeline (REST API)

### Ingesting an Alert (cURL)
```bash
curl -X POST http://localhost:8000/api/alerts/ingest \
  -H "Content-Type: application/json" \
  -H "X-Organization-ID: 00000000-0000-0000-0000-000000000001" \
  -d @sample-data/powershell_exec.json
```

### Ingesting via Bulk CSV (cURL)
```bash
curl -X POST http://localhost:8000/api/alerts/import/csv \
  -H "Content-Type: text/plain" \
  -H "X-Organization-ID: 00000000-0000-0000-0000-000000000001" \
  --data-binary @sample-data/sample_alerts.csv
```

### Querying Alerts
```bash
curl "http://localhost:8000/api/alerts?severity=HIGH&limit=10"
```

