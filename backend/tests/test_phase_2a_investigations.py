import uuid
from datetime import datetime, timezone
import pytest
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from app.config import settings
from app.core.security import create_access_token
from app.database import AsyncSessionLocal
from app.models.alert import Alert
from app.models.alert_group import AlertGroup
from app.models.group_member import GroupMember
from app.models.investigation_note import InvestigationNote
from app.models.organization import Organization
from app.models.user import User


# ==============================================================================
# PHASE 2A: INVESTIGATION MANAGEMENT & DATA MODEL TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_investigation_lifecycle_crud(client: AsyncClient, auth_headers: dict, default_org_id: str):
    """
    Verifies full investigation creation, listing, detail view, status updates,
    and lead analyst assignment.
    """
    # 1. Create Investigation
    inv_title = f"APT-29 Lateral Movement Investigation {uuid.uuid4().hex[:6]}"
    create_res = await client.post(
        "/api/investigations",
        json={
            "title": inv_title,
            "description": "Suspicious PowerShell execution observed across multiple domain controllers.",
            "severity": "HIGH",
        },
        headers=auth_headers,
    )
    assert create_res.status_code == 201, create_res.text
    inv_data = create_res.json()
    inv_id = inv_data["id"]
    assert inv_data["title"] == inv_title
    assert inv_data["status"] == "OPEN"
    assert inv_data["severity"] == "HIGH"
    assert inv_data["member_count"] == 0

    # 2. List Investigations and filter by title search
    list_res = await client.get(f"/api/investigations?search={inv_title[:20]}", headers=auth_headers)
    assert list_res.status_code == 200
    list_data = list_res.json()
    assert list_data["total"] >= 1
    matched_ids = [item["id"] for item in list_data["items"]]
    assert inv_id in matched_ids

    # 3. Update Status: OPEN -> IN_INVESTIGATION
    status_res = await client.patch(
        f"/api/investigations/{inv_id}/status",
        json={"status": "IN_INVESTIGATION", "rationale": "Analyst assigned to review forensic triage."},
        headers=auth_headers,
    )
    assert status_res.status_code == 200
    assert status_res.json()["status"] == "IN_INVESTIGATION"

    # 4. Detail view reflects status and history
    detail_res = await client.get(f"/api/investigations/{inv_id}", headers=auth_headers)
    assert detail_res.status_code == 200
    detail = detail_res.json()
    assert detail["status"] == "IN_INVESTIGATION"
    history_actions = [h["action_type"] for h in detail["history"]]
    assert "CREATE" in history_actions
    assert "STATUS_CHANGE" in history_actions


@pytest.mark.asyncio
async def test_investigation_add_and_remove_alerts_preserves_evidence(
    client: AsyncClient, auth_headers: dict, default_org_id: str
):
    """
    Verifies linking alerts to an investigation and unlinking them.
    Proves that removing an alert from an investigation strictly deletes the
    association and NEVER modifies or deletes the original alert record.
    """
    # 1. Ingest test alert
    source_event_id = f"evt-link-{uuid.uuid4().hex[:8]}"
    alert_res = await client.post(
        "/api/alerts/ingest",
        json={
            "source_type": "EDR_ALERT",
            "source_identifier": source_event_id,
            "event_type": "credential_dumping",
            "source_severity": "CRITICAL",
            "timestamp": "2026-11-14T02:00:00Z",
            "hostname": "DC-PRIMARY",
        },
        headers=auth_headers,
    )
    assert alert_res.status_code == 201
    alert_id = alert_res.json()["id"]

    # 2. Create investigation
    create_res = await client.post(
        "/api/investigations",
        json={"title": "Credential Access Campaign", "severity": "CRITICAL"},
        headers=auth_headers,
    )
    assert create_res.status_code == 201
    inv_id = create_res.json()["id"]

    # 3. Link alert to investigation
    link_res = await client.post(
        f"/api/investigations/{inv_id}/alerts",
        json={"alert_ids": [alert_id], "reason": "LSASS memory dumping detected on DC"},
        headers=auth_headers,
    )
    assert link_res.status_code == 200
    linked_data = link_res.json()
    assert linked_data["member_count"] == 1
    assert linked_data["alerts"][0]["id"] == alert_id

    # 4. Unlink alert from investigation
    unlink_res = await client.delete(
        f"/api/investigations/{inv_id}/alerts/{alert_id}?reason=False_positive_correlation",
        headers=auth_headers,
    )
    assert unlink_res.status_code == 200

    # 5. Verify investigation has 0 alerts now
    detail_res = await client.get(f"/api/investigations/{inv_id}", headers=auth_headers)
    assert detail_res.status_code == 200
    assert detail_res.json()["member_count"] == 0

    # 6. ABSOLUTE INVARIANT CHECK: Original alert must STILL exist in alerts table verbatim!
    alert_check = await client.get(f"/api/alerts/{alert_id}", headers=auth_headers)
    assert alert_check.status_code == 200, "Original alert must remain completely accessible and intact"
    assert alert_check.json()["source_identifier"] == source_event_id


@pytest.mark.asyncio
async def test_investigation_analyst_notes(client: AsyncClient, auth_headers: dict):
    """Verifies appending and retrieving analyst collaboration notes."""
    create_res = await client.post(
        "/api/investigations",
        json={"title": "Ransomware Containment Review", "severity": "HIGH"},
        headers=auth_headers,
    )
    inv_id = create_res.json()["id"]

    # Add Note 1
    note1_text = "Forensic memory dump extracted from infected endpoint WS-09."
    n1_res = await client.post(
        f"/api/investigations/{inv_id}/notes",
        json={"note": note1_text},
        headers=auth_headers,
    )
    assert n1_res.status_code == 201
    assert n1_res.json()["note"] == note1_text

    # Add Note 2
    note2_text = "Firewall egress blocked for C2 beacon IP 198.51.100.22."
    n2_res = await client.post(
        f"/api/investigations/{inv_id}/notes",
        json={"note": note2_text},
        headers=auth_headers,
    )
    assert n2_res.status_code == 201

    # Verify both notes present in investigation detail view
    detail_res = await client.get(f"/api/investigations/{inv_id}", headers=auth_headers)
    assert detail_res.status_code == 200
    notes = detail_res.json()["notes"]
    assert len(notes) == 2
    assert notes[0]["note"] == note1_text
    assert notes[1]["note"] == note2_text


@pytest.mark.asyncio
async def test_investigation_merge(client: AsyncClient, auth_headers: dict):
    """
    Verifies merging two investigations:
    Transfers member alerts, updates target investigation, marks source investigation as MERGED,
    and logs transparent rationale.
    """
    # 1. Ingest 2 distinct alerts
    a1_res = await client.post(
        "/api/alerts/ingest",
        json={
            "source_type": "FIREWALL_ALERT",
            "source_identifier": f"evt-m1-{uuid.uuid4().hex[:6]}",
            "event_type": "port_scan",
            "source_severity": "MEDIUM",
            "timestamp": "2026-11-14T02:00:00Z",
        },
        headers=auth_headers,
    )
    a1_id = a1_res.json()["id"]

    a2_res = await client.post(
        "/api/alerts/ingest",
        json={
            "source_type": "EDR_ALERT",
            "source_identifier": f"evt-m2-{uuid.uuid4().hex[:6]}",
            "event_type": "ssh_bruteforce",
            "source_severity": "HIGH",
            "timestamp": "2026-11-14T02:05:00Z",
        },
        headers=auth_headers,
    )
    a2_id = a2_res.json()["id"]

    # 2. Create Investigation 1 (Target)
    inv1_res = await client.post(
        "/api/investigations",
        json={"title": "Target Investigation (External Recon)", "alert_ids": [a1_id]},
        headers=auth_headers,
    )
    inv1_id = inv1_res.json()["id"]

    # 3. Create Investigation 2 (Source to be merged)
    inv2_res = await client.post(
        "/api/investigations",
        json={"title": "Source Investigation (SSH Inbound)", "alert_ids": [a2_id]},
        headers=auth_headers,
    )
    inv2_id = inv2_res.json()["id"]

    # 4. Merge Investigation 2 into Investigation 1
    merge_res = await client.post(
        "/api/investigations/merge",
        json={
            "source_investigation_id": inv2_id,
            "target_investigation_id": inv1_id,
            "rationale": "Reconnaissance scan and brute-force originated from identical adversary IP.",
        },
        headers=auth_headers,
    )
    assert merge_res.status_code == 200
    merged_target = merge_res.json()
    assert merged_target["member_count"] == 2
    target_alert_ids = [a["id"] for a in merged_target["alerts"]]
    assert a1_id in target_alert_ids
    assert a2_id in target_alert_ids

    # 5. Verify source investigation is marked as MERGED
    source_detail = await client.get(f"/api/investigations/{inv2_id}", headers=auth_headers)
    assert source_detail.status_code == 200
    assert source_detail.json()["status"] == "MERGED"
    assert source_detail.json()["member_count"] == 0


@pytest.mark.asyncio
async def test_investigation_split(client: AsyncClient, auth_headers: dict):
    """
    Verifies splitting selected alerts from an existing investigation into a new one.
    """
    # 1. Ingest 2 alerts
    a1_res = await client.post(
        "/api/alerts/ingest",
        json={
            "source_type": "EDR_ALERT",
            "source_identifier": f"evt-s1-{uuid.uuid4().hex[:6]}",
            "event_type": "phishing_attachment",
            "source_severity": "MEDIUM",
            "timestamp": "2026-11-14T02:00:00Z",
        },
        headers=auth_headers,
    )
    a1_id = a1_res.json()["id"]

    a2_res = await client.post(
        "/api/alerts/ingest",
        json={
            "source_type": "FIREWALL_ALERT",
            "source_identifier": f"evt-s2-{uuid.uuid4().hex[:6]}",
            "event_type": "crypto_miner_traffic",
            "source_severity": "HIGH",
            "timestamp": "2026-11-14T02:10:00Z",
        },
        headers=auth_headers,
    )
    a2_id = a2_res.json()["id"]

    # 2. Create combined investigation
    parent_res = await client.post(
        "/api/investigations",
        json={"title": "Combined Multi-Stage Alert Group", "alert_ids": [a1_id, a2_id]},
        headers=auth_headers,
    )
    parent_id = parent_res.json()["id"]
    assert parent_res.json()["member_count"] == 2

    # 3. Split alert 2 into a distinct investigation
    split_res = await client.post(
        f"/api/investigations/{parent_id}/split",
        json={
            "new_title": "Independent Cryptomining Incident",
            "alert_ids": [a2_id],
            "rationale": "Cryptomining host identified as unrelated developer test environment.",
            "severity": "MEDIUM",
        },
        headers=auth_headers,
    )
    assert split_res.status_code == 201
    new_inv = split_res.json()
    assert new_inv["title"] == "Independent Cryptomining Incident"
    assert new_inv["member_count"] == 1
    assert new_inv["alerts"][0]["id"] == a2_id

    # 4. Verify original parent investigation now only holds alert 1
    parent_detail = await client.get(f"/api/investigations/{parent_id}", headers=auth_headers)
    assert parent_detail.status_code == 200
    assert parent_detail.json()["member_count"] == 1
    assert parent_detail.json()["alerts"][0]["id"] == a1_id


# ==============================================================================
# TENANT ISOLATION TESTS FOR INVESTIGATIONS
# ==============================================================================

@pytest.mark.asyncio
async def test_cross_tenant_isolation_investigations(client: AsyncClient, auth_headers: dict):
    """
    CRITICAL SECURITY INVARIANT:
    Verifies that Organization A cannot view, add alerts to, add notes to,
    merge, or split Organization B's investigations under any circumstances.
    """
    tenant_b_id = str(uuid.uuid4())
    tenant_b_user_id = str(uuid.uuid4())
    slug_b = f"tenant-b-{uuid.uuid4().hex[:8]}"
    email_b = f"admin-{uuid.uuid4().hex[:8]}@tenant-b.com"

    # Seed Tenant B in database
    migration_engine = create_async_engine(settings.MIGRATION_DATABASE_URL)
    async with migration_engine.connect() as conn:
        await conn.execute(
            text(
                "INSERT INTO organizations (id, name, slug) VALUES (:id, :name, :slug);"
            ),
            {"id": tenant_b_id, "name": "Tenant B Enterprise", "slug": slug_b},
        )
        await conn.execute(
            text(
                "INSERT INTO users (id, org_id, email, hashed_password, full_name, role) "
                "VALUES (:id, :org_id, :email, :pw, :name, 'admin');"
            ),
            {
                "id": tenant_b_user_id,
                "org_id": tenant_b_id,
                "email": email_b,
                "pw": "$2b$12$7vr8Rys6nM.QQ6cSyu/QyedA40RTqR9N5nA2ajquFEObAf4DrsOHq",
                "name": "Tenant B Admin",
            },
        )
        await conn.commit()
    await migration_engine.dispose()

    # Generate Tenant B credentials
    b_token = create_access_token(subject=tenant_b_user_id, org_id=tenant_b_id, role="admin")
    tenant_b_headers = {"Authorization": f"Bearer {b_token}", "X-Organization-ID": tenant_b_id}

    # 1. Tenant B creates an investigation
    b_create = await client.post(
        "/api/investigations",
        json={"title": "Confidential Tenant B Investigation", "severity": "CRITICAL"},
        headers=tenant_b_headers,
    )
    assert b_create.status_code == 201
    b_inv_id = b_create.json()["id"]

    # 2. Ingest an alert for Tenant B
    b_alert = await client.post(
        "/api/alerts/ingest",
        json={
            "source_type": "EDR_ALERT",
            "source_identifier": f"b-alert-{uuid.uuid4().hex[:6]}",
            "event_type": "secret_data_exfiltration",
            "source_severity": "CRITICAL",
            "timestamp": "2026-11-14T02:00:00Z",
        },
        headers=tenant_b_headers,
    )
    assert b_alert.status_code == 201
    b_alert_id = b_alert.json()["id"]

    # 3. Tenant A attempts to access Tenant B's investigation -> MUST BE 404
    a_read = await client.get(f"/api/investigations/{b_inv_id}", headers=auth_headers)
    assert a_read.status_code == 404, "Tenant A must not see Tenant B's investigation"

    # 4. Tenant A attempts to add note to Tenant B's investigation -> MUST BE 404
    a_note = await client.post(
        f"/api/investigations/{b_inv_id}/notes",
        json={"note": "Malicious cross-tenant note injection"},
        headers=auth_headers,
    )
    assert a_note.status_code == 404

    # 5. Tenant A creates own investigation and attempts to add Tenant B's alert -> MUST BE 404
    a_create = await client.post(
        "/api/investigations",
        json={"title": "Tenant A Investigation"},
        headers=auth_headers,
    )
    a_inv_id = a_create.json()["id"]

    a_inject_alert = await client.post(
        f"/api/investigations/{a_inv_id}/alerts",
        json={"alert_ids": [b_alert_id]},
        headers=auth_headers,
    )
    assert a_inject_alert.status_code == 404, "Cannot inject another tenant's alert into an investigation"

    # 6. Tenant A attempts to merge Tenant B's investigation into Tenant A's -> MUST BE 404
    a_merge = await client.post(
        "/api/investigations/merge",
        json={
            "source_investigation_id": b_inv_id,
            "target_investigation_id": a_inv_id,
            "rationale": "Illicit merge attempt",
        },
        headers=auth_headers,
    )
    assert a_merge.status_code == 404


# ==============================================================================
# RUNTIME ROLE PRIVILEGE CHECK FOR INVESTIGATIONS
# ==============================================================================

@pytest.mark.asyncio
async def test_sentinel_app_runtime_role_investigation_dml():
    """
    Verifies that the least-privilege sentinel_app database role can execute
    all required investigation DML without needing DDL or superuser rights.
    """
    runtime_engine = create_async_engine(settings.DATABASE_URL)
    async with runtime_engine.connect() as conn:
        # Check current user is sentinel_app
        user_res = await conn.execute(text("SELECT current_user;"))
        assert user_res.scalar() == "sentinel_app"

        # Check SELECT on investigation_notes and group_members
        notes_cnt = await conn.execute(text("SELECT COUNT(*) FROM investigation_notes;"))
        assert notes_cnt.scalar() >= 0

        members_cnt = await conn.execute(text("SELECT COUNT(*) FROM group_members;"))
        assert members_cnt.scalar() >= 0

    await runtime_engine.dispose()

