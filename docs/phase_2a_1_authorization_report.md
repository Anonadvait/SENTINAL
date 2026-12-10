# SENTINEL — Phase 2A.1: Investigation Authorization Verification Report

**Date:** 2026-11-14  
**Scope:** Phase 2A.1 Investigation Role-Based Access Control (RBAC), Authorization Matrix Definition, Organization Membership Verification, and Regression Testing.  
**Platform Status:** Monorepo Verified, All 57 Backend Tests Passing, Docker Stack Fully Healthy.

---

## 1. Executive Summary

Phase 2A.1 enforces strict Role-Based Access Control (RBAC) across all Phase 2A investigation management APIs. The existing dependency-driven authorization system (`require_role`) was systematically applied across every investigation endpoint.

A comprehensive 3-tier authorization model was defined and verified for:
1. **`analyst`** (Junior SOC Analyst / Tier 1-2): Authorized for telemetry triage, viewing investigations/history, creating cases, linking alerts, and appending case notes. Strictly forbidden from changing investigation lifecycle status, assigning lead analysts, removing alerts, merging investigations, or splitting investigations (`HTTP 403 Forbidden`).
2. **`lead_analyst`** (Lead / Senior SOC Analyst): Authorized for all triage actions plus complete case management (status transitions, lead analyst assignments, alert unlinking, merges, and splits).
3. **`admin`** (SOC Manager / Platform Administrator): Full administrative authority across all triage and management operations, including export and audit log inspection.

All 57 backend tests passed with zero regressions. In addition, live API execution against running Docker containers confirmed that sensitive operations are blocked with `HTTP 403 Forbidden` for unauthorized roles, cross-tenant assignments are rejected with `HTTP 400 Bad Request`, and raw security alert evidence remains immutable and intact.

---

## 2. Investigation Authorization Matrix

| Investigation Operation | Endpoint | `analyst` | `lead_analyst` | `admin` | Justification & Policy |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **View investigations** | `GET /api/investigations` | ✅ **Allow** | ✅ **Allow** | ✅ **Allow** | Read-only access to view active and historic tenant investigations for incident triage. |
| **View investigation detail & history** | `GET /api/investigations/{id}` | ✅ **Allow** | ✅ **Allow** | ✅ **Allow** | Full transparency of associated alerts, analyst notes, and append-only action audit history. |
| **Create investigations** | `POST /api/investigations` | ✅ **Allow\*** | ✅ **Allow** | ✅ **Allow** | Any analyst triaging alerts can initiate a case. (\*Setting `lead_analyst_id` at creation requires `lead_analyst` or `admin`). |
| **Add alerts to investigation** | `POST /api/investigations/{id}/alerts` | ✅ **Allow** | ✅ **Allow** | ✅ **Allow** | Analysts can correlate and associate new security events to active investigations. |
| **Add case notes** | `POST /api/investigations/{id}/notes` | ✅ **Allow** | ✅ **Allow** | ✅ **Allow** | Collaborative case journaling and technical findings documentation. |
| **Change investigation status** | `PATCH /api/investigations/{id}/status` | ❌ **Deny (403)** | ✅ **Allow** | ✅ **Allow** | Incident lifecycle transitions (`OPEN`, `IN_INVESTIGATION`, `ESCALATED`, `RESOLVED`, `CLOSED`) require supervisory oversight. |
| **Assign / reassign analyst** | `PATCH /api/investigations/{id}/assign` | ❌ **Deny (403)** | ✅ **Allow** | ✅ **Allow** | Work allocation and lead investigator assignment is a management/lead analyst function. |
| **Remove alert from investigation** | `DELETE /api/investigations/{id}/alerts/{alert_id}` | ❌ **Deny (403)** | ✅ **Allow** | ✅ **Allow** | Decoupling evidence alters case scope; requires lead approval. Raw alert record is preserved. |
| **Merge investigations** | `POST /api/investigations/merge` | ❌ **Deny (403)** | ✅ **Allow** | ✅ **Allow** | Consolidating incident containers and transferring evidence requires lead oversight. |
| **Split investigations** | `POST /api/investigations/{id}/split` | ❌ **Deny (403)** | ✅ **Allow** | ✅ **Allow** | Isolating alert subsets into distinct incident branches alters case boundaries. |

---

## 3. Implemented Authorization Controls

### 3.1 Systematic RBAC Dependency Wiring
Every endpoint in `backend/app/api/routes/investigations.py` now explicitly specifies allowed roles using the existing `require_role` dependency factory:

- **Triage Endpoints (All Roles):**
  ```python
  user: User = Depends(require_role(["analyst", "lead_analyst", "admin"]))
  ```
- **Management Endpoints (Lead & Admin Only):**
  ```python
  user: User = Depends(require_role(["lead_analyst", "admin"]))
  ```

### 3.2 Organization Membership Verification on Assignment
When assigning or reassigning a lead analyst (`POST /api/investigations` with `lead_analyst_id`, or `PATCH /api/investigations/{id}/assign`):
1. Verifies caller has `lead_analyst` or `admin` role (rejects `analyst` with `HTTP 403 Forbidden`).
2. Queries the database ensuring the target user exists AND belongs to the caller's organization (`User.id == payload.lead_analyst_id AND User.org_id == org_id`).
3. Rejects foreign tenant user IDs with `HTTP 400 Bad Request` (`"Assigned user not found in your organization."`).

### 3.3 Evidence Immutability Invariant
When an authorized user unlinks an alert from an investigation (`DELETE /api/investigations/{id}/alerts/{alert_id}`):
- Only the `group_members` association row is deleted.
- The underlying security alert record in `alerts` is never modified or deleted (`REVOKE DELETE ON TABLE alerts FROM sentinel_app;` remains enforced at the database level).
- The alert remains queryable and accessible via `GET /api/alerts/{id}`.

### 3.4 Audit Trail Integration
Every status change, assignment, alert addition/removal, merge, and split logs:
1. An append-only record to `audit_logs` (capturing client IP, user ID, tenant ID, action, and payload details).
2. An append-only decision record to `analyst_actions` (capturing rationale, action type, target ID, and state diff).

---

## 4. Test Suite and Verification Results

### 4.1 Automated Backend Test Suite (57/57 Passed)
**Command:**
```powershell
$env:PYTHONPATH="backend"; backend/.venv/Scripts/pytest.exe backend/tests -v
```

**Output Summary:**
```
collected 57 items

backend\tests\test_alert_ingest.py .....                                 [  8%]
backend\tests\test_alert_retrieval.py ...                                [ 14%]
backend\tests\test_csv_import.py .                                       [ 15%]
backend\tests\test_duplicate_handling.py .                               [ 17%]
backend\tests\test_health.py .                                           [ 19%]
backend\tests\test_invalid_rejection.py ....                             [ 26%]
backend\tests\test_phase_1_2_security.py ................                [ 54%]
backend\tests\test_phase_2a_1_authorization.py ....                      [ 61%]
backend\tests\test_phase_2a_investigations.py .......                    [ 73%]
backend\tests\test_raw_preservation.py .                                 [ 75%]
backend\tests\test_security_audit.py ..............                      [100%]

======================= 57 passed, 5 warnings in 7.27s ========================
```

### 4.2 Specific Authorization Tests Added (`test_phase_2a_1_authorization.py`)

1. **`test_analyst_role_denied_sensitive_management_operations`:**
   - Proves `analyst` receives `HTTP 403 Forbidden` on:
     - Status updates (`PATCH /status`)
     - Analyst assignment (`PATCH /assign`)
     - Alert removal (`DELETE /alerts/{id}`)
     - Investigation merge (`POST /merge`)
     - Investigation split (`POST /split`)
     - Setting `lead_analyst_id` at creation (`POST /`)
2. **`test_analyst_role_permitted_triage_operations`:**
   - Proves `analyst` successfully executes:
     - Case creation without assignment (`POST /`) -> `201 Created`
     - Case listing (`GET /`) -> `200 OK`
     - Alert correlation (`POST /alerts`) -> `200 OK`
     - Case notes (`POST /notes`) -> `201 Created`
     - Investigation details & history (`GET /{id}`) -> `200 OK`
3. **`test_lead_analyst_role_permitted_management_operations`:**
   - Proves `lead_analyst` successfully executes:
     - Case creation with lead assignment -> `201 Created`
     - Status transitions -> `200 OK`
     - Analyst reassignment -> `200 OK`
     - Alert unlinking with raw evidence preservation -> `200 OK`
     - Investigation splitting -> `201 Created`
     - Investigation merging -> `200 OK`
4. **`test_assignment_validates_organization_membership`:**
   - Proves assigning a user from a foreign organization is blocked with `HTTP 400 Bad Request`.

### 4.3 Live Docker Container Verification Output
Direct API calls against the running `sentinel-backend` container:

```
[Analyst Role - Denied Sensitive Management]
Status change status_code: 403 {'detail': "Insufficient permissions: role 'analyst' is not authorized for this operation."}
Reassign status_code: 403 {'detail': "Insufficient permissions: role 'analyst' is not authorized for this operation."}
Merge status_code: 403 {'detail': "Insufficient permissions: role 'analyst' is not authorized for this operation."}
Split status_code: 403 {'detail': "Insufficient permissions: role 'analyst' is not authorized for this operation."}
Unlink status_code: 403 {'detail': "Insufficient permissions: role 'analyst' is not authorized for this operation."}

[Lead Analyst Role - Permitted Management]
Lead create status_code: 201
Lead status change status_code: 200
Lead reassign status_code: 200
```

---

## 5. Modified Files

- [backend/app/api/routes/investigations.py](file:///c:/Users/Asus/OneDrive/Documents/SENTINAL/backend/app/api/routes/investigations.py): Applied `require_role` across all 10 endpoints; added assignment role validation.
- [backend/tests/test_phase_2a_1_authorization.py](file:///c:/Users/Asus/OneDrive/Documents/SENTINAL/backend/tests/test_phase_2a_1_authorization.py): New automated test suite validating RBAC permissions, 403 denials, authorized triage, and organization membership checks.
- [docs/phase_2a_1_authorization_report.md](file:///c:/Users/Asus/OneDrive/Documents/SENTINAL/docs/phase_2a_1_authorization_report.md): Phase 2A.1 verification report and authorization matrix.

---

## 6. Unresolved Issues

* None. All 57 tests pass, container builds succeed, live RBAC is verified, and tenant isolation remains strictly enforced.

---

## 7. Next Steps

With Phase 2A and Phase 2A.1 verified and sealed:
- **Phase 2B (Deterministic Correlation Engine)** is ready to begin upon explicit user approval.

