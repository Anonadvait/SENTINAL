import uuid
from datetime import datetime, timezone
import pytest
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from app.config import settings
from app.core.security import create_access_token


# ==============================================================================
# PHASE 2A.1: INVESTIGATION ROLE-BASED AUTHORIZATION & RBAC VERIFICATION
# ==============================================================================

@pytest.mark.asyncio
async def test_analyst_role_denied_sensitive_management_operations(
    client: AsyncClient,
    analyst_auth_headers: dict,
    auth_headers: dict,
    default_org_id: str,
):
    """
    CRITICAL RBAC CONTROL:
    A standard analyst MUST be forbidden (HTTP 403) from:
    1. Changing investigation status
    2. Assigning / reassigning lead analysts
    3. Removing alerts from an investigation
    4. Merging investigations
    5. Splitting investigations
    6. Setting lead_analyst_id during investigation creation
    """
    # Create baseline investigation and alerts as admin
    a1_res = await client.post(
        "/api/alerts/ingest",
        json={
            "source_type": "EDR_ALERT",
            "source_identifier": f"evt-rbac-{uuid.uuid4().hex[:6]}",
            "event_type": "malware_execution",
            "source_severity": "HIGH",
            "timestamp": "2026-11-14T03:00:00Z",
        },
        headers=auth_headers,
    )
    assert a1_res.status_code == 201
    a1_id = a1_res.json()["id"]

    inv_res = await client.post(
        "/api/investigations",
        json={"title": "RBAC Base Investigation", "alert_ids": [a1_id]},
        headers=auth_headers,
    )
    assert inv_res.status_code == 201
    inv_id = inv_res.json()["id"]

    # 1. Analyst attempts to change status -> 403 Forbidden
    status_res = await client.patch(
        f"/api/investigations/{inv_id}/status",
        json={"status": "CLOSED", "rationale": "Analyst attempted unauthorized closure"},
        headers=analyst_auth_headers,
    )
    assert status_res.status_code == 403
    assert "Insufficient permissions" in status_res.json()["detail"]

    # 2. Analyst attempts to assign / reassign lead analyst -> 403 Forbidden
    assign_res = await client.patch(
        f"/api/investigations/{inv_id}/assign",
        json={"lead_analyst_id": settings.DEFAULT_USER_ID, "rationale": "Analyst self-assigned"},
        headers=analyst_auth_headers,
    )
    assert assign_res.status_code == 403
    assert "Insufficient permissions" in assign_res.json()["detail"]

    # 3. Analyst attempts to remove an alert -> 403 Forbidden
    unlink_res = await client.delete(
        f"/api/investigations/{inv_id}/alerts/{a1_id}",
        headers=analyst_auth_headers,
    )
    assert unlink_res.status_code == 403
    assert "Insufficient permissions" in unlink_res.json()["detail"]

    # 4. Analyst attempts to merge investigations -> 403 Forbidden
    merge_res = await client.post(
        "/api/investigations/merge",
        json={
            "source_investigation_id": inv_id,
            "target_investigation_id": inv_id,
            "rationale": "Analyst unauthorized merge",
        },
        headers=analyst_auth_headers,
    )
    assert merge_res.status_code == 403
    assert "Insufficient permissions" in merge_res.json()["detail"]

    # 5. Analyst attempts to split investigation -> 403 Forbidden
    split_res = await client.post(
        f"/api/investigations/{inv_id}/split",
        json={
            "new_title": "Analyst Split Attempt",
            "alert_ids": [a1_id],
            "rationale": "Unauthorized split",
        },
        headers=analyst_auth_headers,
    )
    assert split_res.status_code == 403
    assert "Insufficient permissions" in split_res.json()["detail"]

    # 6. Analyst attempts to assign lead_analyst_id during creation -> 403 Forbidden
    create_assign_res = await client.post(
        "/api/investigations",
        json={
            "title": "Analyst Attempted Assignment at Creation",
            "lead_analyst_id": settings.DEFAULT_USER_ID,
        },
        headers=analyst_auth_headers,
    )
    assert create_assign_res.status_code == 403
    assert "cannot assign lead analysts" in create_assign_res.json()["detail"]


@pytest.mark.asyncio
async def test_analyst_role_permitted_triage_operations(
    client: AsyncClient,
    analyst_auth_headers: dict,
    auth_headers: dict,
    default_org_id: str,
):
    """
    Verifies that a standard analyst CAN successfully perform triage operations:
    1. List investigations
    2. View investigation detail & history
    3. Create investigation (without assigning lead analyst)
    4. Add alerts to investigation
    5. Add notes to investigation
    """
    # 1. Analyst creates an investigation
    create_res = await client.post(
        "/api/investigations",
        json={"title": "Analyst Initiated Incident", "severity": "MEDIUM"},
        headers=analyst_auth_headers,
    )
    assert create_res.status_code == 201
    inv_id = create_res.json()["id"]

    # 2. Analyst lists investigations
    list_res = await client.get("/api/investigations", headers=analyst_auth_headers)
    assert list_res.status_code == 200
    assert any(item["id"] == inv_id for item in list_res.json()["items"])

    # 3. Analyst adds note
    note_res = await client.post(
        f"/api/investigations/{inv_id}/notes",
        json={"note": "Analyst verified anomalous beaconing behavior on network tap."},
        headers=analyst_auth_headers,
    )
    assert note_res.status_code == 201

    # 4. Analyst links an alert
    alert_res = await client.post(
        "/api/alerts/ingest",
        json={
            "source_type": "FIREWALL_ALERT",
            "source_identifier": f"evt-triage-{uuid.uuid4().hex[:6]}",
            "event_type": "outbound_connection_blocked",
            "source_severity": "MEDIUM",
            "timestamp": "2026-11-14T03:10:00Z",
        },
        headers=auth_headers,
    )
    assert alert_res.status_code == 201
    alert_id = alert_res.json()["id"]

    link_res = await client.post(
        f"/api/investigations/{inv_id}/alerts",
        json={"alert_ids": [alert_id], "reason": "Associated C2 destination port"},
        headers=analyst_auth_headers,
    )
    assert link_res.status_code == 200
    assert link_res.json()["member_count"] == 1

    # 5. Analyst views investigation detail & history
    detail_res = await client.get(f"/api/investigations/{inv_id}", headers=analyst_auth_headers)
    assert detail_res.status_code == 200
    detail = detail_res.json()
    assert len(detail["notes"]) == 1
    assert len(detail["alerts"]) == 1
    assert len(detail["history"]) >= 1


@pytest.mark.asyncio
async def test_lead_analyst_role_permitted_management_operations(
    client: AsyncClient,
    lead_analyst_auth_headers: dict,
    auth_headers: dict,
    default_org_id: str,
):
    """
    Verifies that a lead_analyst has full investigation management privileges:
    1. Status changes
    2. Analyst assignments
    3. Alert unlinking (evidence preserved)
    4. Investigation merges
    5. Investigation splits
    """
    # 1. Ingest 2 alerts
    a1_res = await client.post(
        "/api/alerts/ingest",
        json={
            "source_type": "EDR_ALERT",
            "source_identifier": f"evt-lead1-{uuid.uuid4().hex[:6]}",
            "event_type": "powershell_download_cradle",
            "source_severity": "HIGH",
            "timestamp": "2026-11-14T03:00:00Z",
        },
        headers=auth_headers,
    )
    a1_id = a1_res.json()["id"]

    a2_res = await client.post(
        "/api/alerts/ingest",
        json={
            "source_type": "EDR_ALERT",
            "source_identifier": f"evt-lead2-{uuid.uuid4().hex[:6]}",
            "event_type": "persistence_scheduled_task",
            "source_severity": "CRITICAL",
            "timestamp": "2026-11-14T03:05:00Z",
        },
        headers=auth_headers,
    )
    a2_id = a2_res.json()["id"]

    # 2. Lead Analyst creates investigation with assignment
    create_res = await client.post(
        "/api/investigations",
        json={
            "title": "Lead Managed Investigation",
            "severity": "HIGH",
            "lead_analyst_id": settings.DEFAULT_USER_ID,
            "alert_ids": [a1_id, a2_id],
        },
        headers=lead_analyst_auth_headers,
    )
    assert create_res.status_code == 201
    inv_id = create_res.json()["id"]

    # 3. Lead Analyst updates status
    status_res = await client.patch(
        f"/api/investigations/{inv_id}/status",
        json={"status": "IN_INVESTIGATION", "rationale": "Active forensic analysis underway"},
        headers=lead_analyst_auth_headers,
    )
    assert status_res.status_code == 200
    assert status_res.json()["status"] == "IN_INVESTIGATION"

    # 4. Lead Analyst reassigns lead analyst
    assign_res = await client.patch(
        f"/api/investigations/{inv_id}/assign",
        json={
            "lead_analyst_id": "00000000-0000-0000-0000-000000000004",
            "rationale": "Reassigned to Junior SOC Analyst for containment verification",
        },
        headers=lead_analyst_auth_headers,
    )
    assert assign_res.status_code == 200

    # 5. Lead Analyst unlinks an alert -> verifies original alert preserved intact
    unlink_res = await client.delete(
        f"/api/investigations/{inv_id}/alerts/{a1_id}?reason=Split_candidate",
        headers=lead_analyst_auth_headers,
    )
    assert unlink_res.status_code == 200

    # Original alert must remain untouched in alerts table
    alert_check = await client.get(f"/api/alerts/{a1_id}", headers=lead_analyst_auth_headers)
    assert alert_check.status_code == 200

    # 6. Lead Analyst splits alert 2
    split_res = await client.post(
        f"/api/investigations/{inv_id}/split",
        json={
            "new_title": "Lead Split Persistence Branch",
            "alert_ids": [a2_id],
            "rationale": "Persistence branch isolated for independent remediation",
        },
        headers=lead_analyst_auth_headers,
    )
    assert split_res.status_code == 201
    new_inv_id = split_res.json()["id"]

    # 7. Lead Analyst merges them back
    merge_res = await client.post(
        "/api/investigations/merge",
        json={
            "source_investigation_id": new_inv_id,
            "target_investigation_id": inv_id,
            "rationale": "Re-consolidating incident branches",
        },
        headers=lead_analyst_auth_headers,
    )
    assert merge_res.status_code == 200
    assert merge_res.json()["status"] == "IN_INVESTIGATION"


@pytest.mark.asyncio
async def test_assignment_validates_organization_membership(
    client: AsyncClient,
    lead_analyst_auth_headers: dict,
    default_org_id: str,
):
    """
    CRITICAL TENANT BOUNDARY:
    Attempting to assign a user that does NOT belong to the organization
    must fail with HTTP 400 Bad Request.
    """
    # 1. Create Tenant B with a user
    tenant_b_id = str(uuid.uuid4())
    tenant_b_user_id = str(uuid.uuid4())
    slug_b = f"foreign-org-{uuid.uuid4().hex[:6]}"
    email_b = f"foreign-user-{uuid.uuid4().hex[:6]}@foreign.corp"

    migration_engine = create_async_engine(settings.MIGRATION_DATABASE_URL)
    async with migration_engine.connect() as conn:
        await conn.execute(
            text("INSERT INTO organizations (id, name, slug) VALUES (:id, :name, :slug);"),
            {"id": tenant_b_id, "name": "Foreign Corp", "slug": slug_b},
        )
        await conn.execute(
            text(
                "INSERT INTO users (id, org_id, email, hashed_password, full_name, role) "
                "VALUES (:id, :org_id, :email, :pw, 'Foreign Analyst', 'analyst');"
            ),
            {
                "id": tenant_b_user_id,
                "org_id": tenant_b_id,
                "email": email_b,
                "pw": "$2b$12$7vr8Rys6nM.QQ6cSyu/QyedA40RTqR9N5nA2ajquFEObAf4DrsOHq",
            },
        )
        await conn.commit()
    await migration_engine.dispose()

    # 2. Attempt to create investigation assigning Foreign User -> 400 Bad Request
    bad_create = await client.post(
        "/api/investigations",
        json={
            "title": "Cross Tenant Assignment Attempt",
            "lead_analyst_id": tenant_b_user_id,
        },
        headers=lead_analyst_auth_headers,
    )
    assert bad_create.status_code == 400
    assert "not found in your organization" in bad_create.json()["detail"]

    # 3. Create valid investigation in Org A
    valid_create = await client.post(
        "/api/investigations",
        json={"title": "Valid Tenant A Investigation"},
        headers=lead_analyst_auth_headers,
    )
    assert valid_create.status_code == 201
    inv_id = valid_create.json()["id"]

    # 4. Attempt to reassign valid investigation to Foreign User -> 400 Bad Request
    bad_assign = await client.patch(
        f"/api/investigations/{inv_id}/assign",
        json={"lead_analyst_id": tenant_b_user_id, "rationale": "Illicit reassignment"},
        headers=lead_analyst_auth_headers,
    )
    assert bad_assign.status_code == 400
    assert "not found in your organization" in bad_assign.json()["detail"]

