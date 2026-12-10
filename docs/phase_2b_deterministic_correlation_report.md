# SENTINEL — Phase 2B: Deterministic Alert Correlation Engine Report

**Project:** SENTINEL — Professional Cybersecurity Alert Intelligence and Investigation Management Platform  
**Phase:** 2B — Deterministic Alert Correlation Engine  
**Status:** IMPLEMENTED, HARDENED, AND FULLY VERIFIED  
**Date:** 2026-11-14  

---

## 1. Executive Summary & Authorization Compliance

In accordance with explicit authorization instructions, **Phase 2B (Deterministic Alert Correlation Engine)** has been designed and implemented strictly according to core architectural principles:

1. **Deterministic Matching Only:** Correlation candidates are identified purely through structured, verifiable evidence (cryptographic file hashes, internal hostnames, user account activity, directional network flows, shared private IPs, process execution context, and specific domain indicators).
2. **Zero Automatic Grouping (Absolute Invariant):**
   - The engine **never** automatically creates investigations.
   - The engine **never** automatically adds or removes alerts from investigations.
   - The engine **never** modifies alert status or dismisses alerts.
   - Every correlation link is stored with `status = 'CANDIDATE'`.
3. **No Black-Box AI Confidence Gauges:**
   - Technical similarity scores are stored internally as numeric reference floats (0.0 to 1.0) and are **never** rendered in analyst-facing interfaces as percentage certainty gauges or confidence meters.
   - Full explainability is provided for every match: matched entity type, normalized entity value, raw verbatim value, extraction source field path, candidate field path, supporting evidence items, and contradictory signals.
4. **Noise Dampening & False-Positive Elimination:**
   - Overlap on public DNS resolvers (e.g. `8.8.8.8`, `1.1.1.1`), shared CDNs, common external domains (`microsoft.com`, `google.com`, etc.), generic usernames (`admin`, `root`, `system`), generic processes (`cmd.exe`, `svchost.exe`), or common ports **never** constitutes sufficient evidence for correlation on its own.
5. **Strict Multi-Tenant Isolation:**
   - All correlation candidate queries and evaluations are strictly partitioned by `org_id`.
   - Alerts from Organization A are physically and logically incapable of correlating with alerts from Organization B.
6. **Immutable Evidence Preservation:**
   - Original alert records in `alerts` remain untouched. Database-level permissions for the application runtime (`sentinel_app`) strictly prohibit `DELETE` operations on `alerts`.

---

## 2. Correlation Engine Architecture

The Phase 2B correlation engine is organized in a modular service architecture under `backend/app/services/correlation/`:

```
backend/app/services/correlation/
├── __init__.py                 # Service module interface
├── entity_normalizer.py        # Validates and canonicalizes IPs, hostnames, domains, hashes, users, processes
├── entity_extractor.py         # Extracts entities from first-class columns & JSON payloads with provenance
├── contradiction_handler.py    # Detects environmental and structural conflicts between alert pairs
├── correlation_rules.py        # Deterministic rule implementations (Hostname, Hash, IP, User, Process, Domain)
├── deterministic_matcher.py    # Coordinates extraction, rule evaluation, noise dampening, and scoring
└── correlation_service.py      # Database operations, tenant isolation, candidate upserts, and querying
```

### Flow of Deterministic Alert Evaluation
```
┌────────────────────────────────────────────────────────────┐
│                    Target Alert (Alert A)                  │
└─────────────────────────────┬──────────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────────┐
│           Entity Extractor + Entity Normalizer             │
│   • Canonicalizes IPs, hostnames, usernames, hashes        │
│   • Preserves exact source field provenance & raw values   │
└─────────────────────────────┬──────────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────────┐
│      Tenant Candidates Query (org_id == org_id, id != A)    │
└─────────────────────────────┬──────────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────────┐
│                  Contradiction Handler                     │
│   • PUBLIC_INFRASTRUCTURE_ONLY (8.8.8.8 / google.com only)  │
│   • DIFFERENT_HOST_CONTEXT (Generic user across hosts)     │
│   • CONFLICTING_OS_PLATFORM (Windows path vs Linux path)   │
│   • TEMPORAL_WINDOW_DISPARITY (> 30 days separation)       │
└─────────────────────────────┬──────────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────────┐
│              Deterministic Matching Rules                  │
│   • SAME_HOSTNAME               • SAME_FILE_HASH           │
│   • SAME_USERNAME_ACTIVITY      • MATCHING_IP_COMMUNICATION│
│   • SHARED_PROCESS_CONTEXT      • RELATED_DOMAIN_INDICATOR │
└─────────────────────────────┬──────────────────────────────┘
                              │
                              ▼
┌────────────────────────────────────────────────────────────┐
│                  Correlation Result Storage                │
│   • status: 'CANDIDATE'                                    │
│   • details: JSONB (matched entity, supporting evidence,   │
│              contradictory evidence, provenance)           │
└────────────────────────────────────────────────────────────┘
```

---

## 3. Entity Extraction and Provenance Preservation

Every entity extracted from an alert retains full attribution to its originating field:

- **Entity Types Supported:**
  - `IP`: IPv4 and IPv6 addresses validated via Python `ipaddress`. Classified as private, public, loopback, or public resolver.
  - `HOSTNAME`: Canonical lowercase FQDN and short hostname (before first dot). Localhost and generic VM tags flagged.
  - `FILE_HASH`: Hexadecimal MD5 (32 chars), SHA-1 (40 chars), and SHA-256 (64 chars). Rejects null/empty hashes.
  - `USERNAME`: Normalized lowercase with domain prefixes (`CORP\`) and email domains (`@corp.local`) cleanly removed. Generic system usernames (`admin`, `root`, `administrator`, `guest`, `system`) explicitly flagged.
  - `PROCESS`: Executable name and normalized path. Generic system binaries (`svchost.exe`, `cmd.exe`, `powershell.exe`, `bash`) flagged.
  - `DOMAIN`: Canonical domain names with protocol, URI path, and port numbers stripped. Benign cloud/infrastructure domains flagged.
  - `DEVICE_ID`: Hardware MAC addresses, agent GUIDs, and asset identifiers.
  - `EVENT_TYPE`: Normalized uppercase event names. Generic events (`AUTHENTICATION_FAILURE`, `NETWORK_TRAFFIC`) flagged.

- **Provenance Preservation Model:**
  ```python
  @dataclass
  class ExtractedEntity:
      entity_type: str            # IP, HOSTNAME, USERNAME, FILE_HASH, PROCESS, DOMAIN, etc.
      normalized_value: str       # Canonical value used for matching
      raw_value: str              # Verbatim value as received in source payload
      source_field: str           # Path where extracted: e.g., 'source_ip', 'raw_alert.file_hash'
      is_generic_or_common: bool  # Flag indicating whether entity is common infrastructure or generic
      metadata: Dict[str, Any]    # Contextual metadata (algorithm, is_private, direction, etc.)
  ```

---

## 4. Deterministic Matching Rules Specification

| Rule Name | Target Entity | Base Score | Matching Criteria & Noise Dampening |
| :--- | :--- | :--- | :--- |
| `SAME_HOSTNAME` | Hostname / FQDN | `0.85` | Exact match on canonical hostname or short hostname. Ignores `localhost` or generic host labels. |
| `SAME_FILE_HASH` | Cryptographic Hash | `0.90` | Exact match on MD5, SHA-1, or SHA-256. Automatically filters known null/empty hashes. |
| `SAME_USERNAME_ACTIVITY` | User Account | `0.70` | Non-generic usernames match directly. Generic accounts (`admin`, `root`, etc.) **require** corroborating shared host context or private IP to trigger (`score=0.60`); uncorroborated generic usernames are suppressed. |
| `MATCHING_IP_COMMUNICATION` | Network IP | `0.80` | Matches directional flows (`source_ip` $\rightarrow$ `destination_ip` or pivot) with `score=0.85`. Matches shared private IP with `score=0.80`. Matches dedicated non-resolver public IP with `score=0.75`. Rejects public resolvers/CDNs (`8.8.8.8`, `1.1.1.1`). |
| `SHARED_PROCESS_CONTEXT` | Process / Binary | `0.75` | Specific executable names match directly. Generic binaries (`cmd.exe`, `svchost.exe`) **require** shared host context to match (`score=0.65`); otherwise suppressed. |
| `RELATED_DOMAIN_INDICATOR` | Domain Name | `0.85` | Matches non-common domains from network logs or DNS queries. Rejects common public/CDN domains (`google.com`, `microsoft.com`, `windowsupdate.com`, etc.). |

---

## 5. Noise Dampening & Contradiction Detection

To eliminate SOC alert fatigue and false correlations, the `ContradictionHandler` assesses environmental signals before confirming candidates:

1. **`PUBLIC_INFRASTRUCTURE_ONLY`:**
   - Triggered when the only overlapping entity between two alerts is a public DNS resolver (e.g., `8.8.8.8`, `1.1.1.1`), loopback (`127.0.0.1`), or common external domain (`microsoft.com`).
   - **Enforcement:** Disqualifies the alert pair entirely. No candidate records are emitted.
2. **`DIFFERENT_HOST_CONTEXT`:**
   - Triggered when generic usernames (`admin`, `root`) or generic processes (`cmd.exe`) are observed on distinctly different hostnames without shared private IP communication or shared cryptographic hash.
   - **Enforcement:** Suppressed by rules and documented in contradiction records.
3. **`CONFLICTING_OS_PLATFORM`:**
   - Triggered when one alert originates from a Windows platform (Windows paths `C:\...`, `.exe` binaries, Windows OS tag) and the other from a Linux/Unix platform (`/usr/bin/...`, Linux OS tag).
   - **Enforcement:** Attaches `CONFLICTING_OS_PLATFORM` to `contradictory_evidence` and applies a technical score penalty (-0.15).
4. **`TEMPORAL_WINDOW_DISPARITY`:**
   - Triggered when alert occurrence timestamps are separated by more than 30 days without continuous activity.
   - **Enforcement:** Attaches `TEMPORAL_WINDOW_DISPARITY` and applies a penalty (-0.15).

---

## 6. Database Schema & Privilege Hardening

### Migration `002_phase_2b_deterministic_correlation.sql`
The `correlation_results` table was updated to support deterministic candidates, deduplication, and indexed queries:

```sql
-- Add candidate status column
ALTER TABLE correlation_results 
ADD COLUMN IF NOT EXISTS status VARCHAR(50) NOT NULL DEFAULT 'CANDIDATE';

-- Prevent duplicate correlation links for the same rule
CREATE UNIQUE INDEX IF NOT EXISTS uq_correlation_candidate_pair 
ON correlation_results (alert_id, correlated_alert_id, rule_name);

-- Optimize tenant-scoped queries
CREATE INDEX IF NOT EXISTS idx_correlation_source 
ON correlation_results (org_id, alert_id);

CREATE INDEX IF NOT EXISTS idx_correlation_target 
ON correlation_results (org_id, correlated_alert_id);

-- Least-privilege grant for runtime user
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE correlation_results TO sentinel_app;
```

### Table Schema Summary
- `id` (UUID, PK)
- `org_id` (UUID, FK $\rightarrow$ organizations, ON DELETE CASCADE)
- `alert_id` (UUID, FK $\rightarrow$ alerts, ON DELETE CASCADE)
- `correlated_alert_id` (UUID, FK $\rightarrow$ alerts, ON DELETE CASCADE)
- `rule_name` (VARCHAR(100))
- `score` (NUMERIC(5,4))
- `status` (VARCHAR(50), default `'CANDIDATE'`)
- `details` (JSONB, containing explainability payload)
- `created_at` (TIMESTAMPTZ)

---

## 7. API Specification

All endpoints require Bearer JWT authentication and verify tenant boundaries.

### 1. `POST /api/alerts/{alert_id}/correlate`
Evaluates deterministic correlation rules for an alert against all existing alerts belonging to the caller's organization.

- **Roles Allowed:** `analyst`, `lead_analyst`, `admin`
- **Request Body (Optional):**
  ```json
  {
    "force_reevaluate": true
  }
  ```
- **Response (`200 OK`):**
  ```json
  {
    "evaluated_alert_id": "a860ad26-afef-4742-8deb-abd4ab15e3d3",
    "total_candidates_found": 2,
    "rules_triggered": ["SAME_FILE_HASH", "SAME_HOSTNAME"],
    "candidates": [
      {
        "id": "e0378627-2c94-4c4f-9e8a-e55d61483fc1",
        "org_id": "00000000-0000-0000-0000-000000000001",
        "alert_id": "a860ad26-afef-4742-8deb-abd4ab15e3d3",
        "correlated_alert_id": "b735fe12-70b1-42e5-bc09-0824cf1808df",
        "rule_name": "SAME_FILE_HASH",
        "status": "CANDIDATE",
        "score": 0.9000,
        "details": {
          "matched_entity_type": "FILE_HASH",
          "matched_entity_value": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          "source_field": "normalized_data.additional_attributes.file_hash",
          "candidate_field": "normalized_data.additional_attributes.file_hash",
          "supporting_evidence": [
            {
              "description": "Identical SHA256 file hash 'ffff...'",
              "algorithm": "SHA256",
              "source_field": "normalized_data.additional_attributes.file_hash",
              "source_raw": "ffff...",
              "candidate_field": "normalized_data.additional_attributes.file_hash",
              "candidate_raw": "ffff..."
            }
          ],
          "contradictory_evidence": []
        },
        "correlated_alert": {
          "id": "b735fe12-70b1-42e5-bc09-0824cf1808df",
          "source_type": "SIEM_ALERT",
          "source_identifier": "LIVE-SIEM-99",
          "event_type": "PERSISTENCE_DETECTED",
          "source_severity": "CRITICAL",
          "timestamp": "2026-11-14T00:05:00Z",
          "hostname": "dc-live.corp",
          "username": null,
          "source_ip": null,
          "destination_ip": null
        },
        "created_at": "2026-11-14T00:05:30.123456Z"
      }
    ]
  }
  ```
- **Audit Action:** `ALERT_CORRELATION_EVALUATED`

---

### 2. `GET /api/alerts/{alert_id}/correlations`
Retrieves all correlation candidates and technical explainability records for a specific alert.

- **Roles Allowed:** `analyst`, `lead_analyst`, `admin`
- **Response (`200 OK`):** List of `CorrelationCandidateResponse` objects ordered by technical score descending.
- **Audit Action:** `ALERT_CORRELATIONS_ACCESSED`

---

### 3. `GET /api/correlations/{correlation_id}`
Retrieves full granular details for a single candidate correlation link, including summaries for both the source alert and candidate alert.

- **Roles Allowed:** `analyst`, `lead_analyst`, `admin`
- **Response (`200 OK`):** `CorrelationDetailResponse`
- **Audit Action:** `CORRELATION_DETAIL_ACCESSED`

---

## 8. Verification & Test Evidence

### Automated Test Suite
A dedicated test suite was implemented in `backend/tests/test_phase_2b_correlation.py`:

```
backend/tests/test_phase_2b_correlation.py::test_entity_normalizer_ip PASSED
backend/tests/test_phase_2b_correlation.py::test_entity_normalizer_domain PASSED
backend/tests/test_phase_2b_correlation.py::test_entity_normalizer_hash PASSED
backend/tests/test_phase_2b_correlation.py::test_entity_normalizer_username PASSED
backend/tests/test_phase_2b_correlation.py::test_entity_normalizer_process PASSED
backend/tests/test_phase_2b_correlation.py::test_entity_extractor_preserves_provenance PASSED
backend/tests/test_phase_2b_correlation.py::test_rule_same_hostname PASSED
backend/tests/test_phase_2b_correlation.py::test_rule_same_file_hash PASSED
backend/tests/test_phase_2b_correlation.py::test_rule_same_username_with_context PASSED
backend/tests/test_phase_2b_correlation.py::test_rule_matching_ip_communication_noise_dampening PASSED
backend/tests/test_phase_2b_correlation.py::test_rule_related_domain_indicator PASSED
backend/tests/test_phase_2b_correlation.py::test_contradiction_handler_detections PASSED
backend/tests/test_phase_2b_correlation.py::test_deterministic_correlation_end_to_end PASSED
backend/tests/test_phase_2b_correlation.py::test_cross_tenant_isolation_correlation PASSED
```

### Full Regression Suite
The entire backend test suite was executed across all phases (Phase 1, Phase 1.1, Phase 1.2, Phase 1.3, Phase 2A, Phase 2A.1, and Phase 2B):
```
======================= 71 passed, 5 warnings in 10.41s =======================
```

### Live Docker Container Verification
The Docker container `sentinel-backend` was rebuilt and verified live against the running PostgreSQL (`sentinel-db`) and Redis (`sentinel-redis`) instances:

1. **Container Rebuild:** Rebuilt image `sentinal-backend` and restarted service.
2. **Health Check:** `GET http://localhost:8000/api/health` returned HTTP 200 with all dependencies healthy (`database: healthy`, `redis: healthy`).
3. **OpenAPI Discovery:** Verified `/api/openapi.json` registers `/api/alerts/{alert_id}/correlate`, `/api/alerts/{alert_id}/correlations`, and `/api/correlations/{correlation_id}`.
4. **End-to-End Live Ingestion & Correlation:**
   - Ingested two distinct alerts with identical cryptographic hash and internal hostname.
   - Called `POST /api/alerts/{alert_id}/correlate` $\rightarrow$ returned HTTP 200, discovering candidates under `SAME_FILE_HASH` and `SAME_HOSTNAME`.
   - Verified candidate detail response provided full entity provenance, source and candidate field paths, and supporting evidence.
   - Verified audit log table `audit_logs` recorded `ALERT_CORRELATION_EVALUATED` and `ALERT_CORRELATIONS_ACCESSED`.

---

## 9. Conclusion & Phase 2C Readiness

Phase 2B is complete and verified. The deterministic correlation engine provides auditable, explainable, and noise-dampened correlation candidates while strictly upholding zero automatic grouping, raw alert immutability, least privilege database access, and complete multi-tenant isolation.

