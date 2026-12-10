import hashlib
import uuid
from datetime import datetime, timedelta, timezone
import pytest
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.config import settings
from app.core.security import create_access_token, hash_password
from app.database import AsyncSessionLocal


@pytest.mark.asyncio
async def test_unauthenticated_requests_rejected(client: AsyncClient):
    """
    PRIORITY 1 VERIFICATION:
    Unauthenticated requests to protected endpoints must be rejected with HTTP 401.
    """
    # 1. Alert list endpoint
    res = await client.get("/api/alerts")
    assert res.status_code == 401
    assert "WWW-Authenticate" in res.headers

    # 2. Alert ingest endpoint
    res = await client.post("/api/alerts/ingest", json={"source_type": "SIEM_ALERT"})
    assert res.status_code == 401

    # 3. Overview metrics endpoint
    res = await client.get("/api/overview")
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_cross_tenant_spoofing_blocked(client: AsyncClient, auth_headers: dict):
    """
    PRIORITY 1 VERIFICATION:
    An authenticated user belonging to Org A cannot access or ingest into Org B
    by manipulating the 'X-Organization-ID' request header.
    Must return HTTP 403 Forbidden.
    """
    spoofed_org_id = str(uuid.uuid4())
    headers = {**auth_headers, "X-Organization-ID": spoofed_org_id}

    # Attempt to query alert list for spoofed org
    res = await client.get("/api/alerts", headers=headers)
    assert res.status_code == 403
    assert "Tenant authorization violation" in res.json()["detail"]

    # Attempt to ingest into spoofed org
    payload = {
        "source_type": "MANUAL_UPLOAD",
        "source_identifier": f"SPOOF-{uuid.uuid4().hex[:6]}",
        "event_type": "TEST",
        "source_severity": "LOW",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    res_ingest = await client.post("/api/alerts/ingest", json=payload, headers=headers)
    assert res_ingest.status_code == 403
    assert "Tenant authorization violation" in res_ingest.json()["detail"]


@pytest.mark.asyncio
async def test_cross_tenant_data_isolation(client: AsyncClient, default_org_id: str, auth_headers: dict):
    """
    PRIORITY 1 VERIFICATION:
    Alerts ingested by Organization A are strictly invisible to Organization B.
    """
    org_b_id = str(uuid.uuid4())
    user_b_id = str(uuid.uuid4())

    async with AsyncSessionLocal() as session:
        # Seed Org B and User B
        await session.execute(
            text("INSERT INTO organizations (id, name, slug) VALUES (:id, :name, :slug)"),
            {"id": org_b_id, "name": "Isolated Tenant B", "slug": f"org-b-{org_b_id[:6]}"},
        )
        await session.execute(
            text(
                "INSERT INTO users (id, org_id, email, full_name, role, hashed_password) "
                "VALUES (:id, :org_id, :email, :full_name, :role, :hashed_password)"
            ),
            {
                "id": user_b_id,
                "org_id": org_b_id,
                "email": f"analyst@{org_b_id[:6]}.local",
                "full_name": "Analyst B",
                "role": "analyst",
                "hashed_password": hash_password("ValidPassword123!"),
            },
        )
        await session.commit()

    token_b = create_access_token(subject=user_b_id, org_id=org_b_id, role="analyst")
    headers_b = {"Authorization": f"Bearer {token_b}", "X-Organization-ID": org_b_id}

    # Ingest alert into Org A
    unique_id = f"ISOLATION-{uuid.uuid4().hex[:6]}"
    res_a = await client.post(
        "/api/alerts/ingest",
        json={
            "source_type": "SIEM_ALERT",
            "source_identifier": unique_id,
            "event_type": "CONFIDENTIAL_EVENT",
            "source_severity": "HIGH",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "hostname": "ORG-A-SECRET-DC",
        },
        headers=auth_headers,
    )
    assert res_a.status_code == 201
    alert_a_id = res_a.json()["id"]

    # Org B attempts to retrieve Org A's alert directly
    res_b = await client.get(f"/api/alerts/{alert_a_id}", headers=headers_b)
    assert res_b.status_code == 404

    # Org B lists alerts -> Org A's alert must not appear
    res_b_list = await client.get("/api/alerts", headers=headers_b)
    assert res_b_list.status_code == 200
    alert_ids = [a["id"] for a in res_b_list.json()["items"]]
    assert alert_a_id not in alert_ids


@pytest.mark.asyncio
async def test_invalid_and_expired_jwt_rejected(client: AsyncClient, default_org_id: str):
    """
    PRIORITY 1 VERIFICATION:
    Malformed, tampered, or expired tokens are rejected with HTTP 401.
    """
    # 1. Malformed token
    res1 = await client.get("/api/alerts", headers={"Authorization": "Bearer not-a-valid-jwt"})
    assert res1.status_code == 401

    # 2. Expired token
    expired_token = create_access_token(
        subject=str(uuid.uuid4()),
        org_id=default_org_id,
        role="analyst",
        expires_delta=timedelta(minutes=-10),
    )
    res2 = await client.get("/api/alerts", headers={"Authorization": f"Bearer {expired_token}"})
    assert res2.status_code == 401


@pytest.mark.asyncio
async def test_auth_login_endpoints(client: AsyncClient):
    """
    PRIORITY 1 VERIFICATION:
    Login endpoint verifies bcrypt password hashes, issues JWTs, and rejects bad credentials.
    """
    # 1. Successful login with seeded default credentials
    login_res = await client.post(
        "/api/auth/login",
        json={"email": "analyst@sentinel.local", "password": "SentinelAdmin123!"},
    )
    assert login_res.status_code == 200
    data = login_res.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"
    assert data["user"]["email"] == "analyst@sentinel.local"

    # 2. Bad password
    bad_res = await client.post(
        "/api/auth/login",
        json={"email": "analyst@sentinel.local", "password": "WrongPassword999!"},
    )
    assert bad_res.status_code == 401
    assert "Invalid email or password" in bad_res.json()["detail"]


@pytest.mark.asyncio
async def test_reused_identifier_with_new_timestamp_accepted(
    client: AsyncClient, default_org_id: str, auth_headers: dict
):
    """
    PRIORITY 3 VERIFICATION:
    A reused source identifier (e.g. firewall rule ID or syslog sequence)
    with a new timestamp and distinct event is accepted rather than discarded.
    """
    reused_id = f"REUSED-RULE-{uuid.uuid4().hex[:6]}"

    # Event 1: Morning event
    event_1 = {
        "source_type": "FIREWALL_ALERT",
        "source_identifier": reused_id,
        "event_type": "PORT_SCAN_DETECTED",
        "source_severity": "LOW",
        "timestamp": "2026-11-10T08:00:00Z",
        "source_ip": "192.168.1.100",
        "destination_ip": "10.0.0.1",
    }
    res1 = await client.post("/api/alerts/ingest", json=event_1, headers=auth_headers)
    assert res1.status_code == 201

    # Event 2: Evening event with same rule ID but new timestamp and critical severity
    event_2 = {
        "source_type": "FIREWALL_ALERT",
        "source_identifier": reused_id,
        "event_type": "RANSOMWARE_C2_COMMUNICATION",
        "source_severity": "CRITICAL",
        "timestamp": "2026-11-14T08:00:00Z",
        "source_ip": "10.0.4.55",
        "destination_ip": "198.51.100.88",
    }
    res2 = await client.post("/api/alerts/ingest", json=event_2, headers=auth_headers)
    # MUST SUCCEED with 201 Created (remediation proved)
    assert res2.status_code == 201, f"Failed with {res2.status_code}: {res2.text}"
    assert res2.json()["id"] != res1.json()["id"]


@pytest.mark.asyncio
async def test_exact_delivery_rejected_as_duplicate(
    client: AsyncClient, default_org_id: str, auth_headers: dict
):
    """
    PRIORITY 3 VERIFICATION:
    Exact duplicate transmission is detected and rejected with HTTP 409 Conflict.
    """
    exact_id = f"EXACT-{uuid.uuid4().hex[:6]}"
    payload = {
        "source_type": "EDR_ALERT",
        "source_identifier": exact_id,
        "event_type": "PROCESS_INJECTION",
        "source_severity": "HIGH",
        "timestamp": "2026-11-14T01:00:00Z",
        "hostname": "WORKSTATION-01",
    }

    res1 = await client.post("/api/alerts/ingest", json=payload, headers=auth_headers)
    assert res1.status_code == 201

    # Exact duplicate delivery
    res2 = await client.post("/api/alerts/ingest", json=payload, headers=auth_headers)
    assert res2.status_code == 409
    assert res2.json()["error"] == "DUPLICATE_ALERT"


@pytest.mark.asyncio
async def test_raw_alert_database_mutation_prevented(default_org_id: str):
    """
    PRIORITY 4 VERIFICATION:
    PostgreSQL triggers strictly prevent mutation of raw_alert in the database.
    Direct SQL UPDATE must raise a database exception.
    """
    async with AsyncSessionLocal() as session:
        # Create an alert to test
        alert_id = uuid.uuid4()
        fingerprint = f"fp-immutability-test-{uuid.uuid4().hex[:8]}"
        await session.execute(
            text(
                "INSERT INTO alerts (id, org_id, source_type, source_identifier, event_type, "
                "source_severity, status, timestamp, raw_alert, normalized_data, dedup_fingerprint) "
                "VALUES (:id, :org_id, 'SIEM_ALERT', 'TEST-IMMUTABLE', 'TEST', 'LOW', 'PENDING_REVIEW', NOW(), "
                "'{\"original\": true}'::jsonb, '{\"schema\": 1}'::jsonb, :fp)"
            ),
            {"id": alert_id, "org_id": default_org_id, "fp": fingerprint},
        )
        await session.commit()

        # Attempt to mutate raw_alert via SQL
        with pytest.raises(DBAPIError) as exc_info:
            await session.execute(
                text("UPDATE alerts SET raw_alert = '{\"tampered\": true}'::jsonb WHERE id = :id"),
                {"id": alert_id},
            )
            await session.commit()

        assert "alerts.raw_alert is immutable" in str(exc_info.value)


@pytest.mark.asyncio
async def test_dedup_fingerprint_database_mutation_prevented(default_org_id: str):
    """
    PRIORITY 4 VERIFICATION:
    PostgreSQL triggers strictly prevent mutation of dedup_fingerprint.
    """
    async with AsyncSessionLocal() as session:
        alert_id = uuid.uuid4()
        fp1 = f"fp1-{uuid.uuid4().hex[:8]}"
        fp2 = f"fp2-{uuid.uuid4().hex[:8]}"
        await session.execute(
            text(
                "INSERT INTO alerts (id, org_id, source_type, source_identifier, event_type, "
                "source_severity, status, timestamp, raw_alert, normalized_data, dedup_fingerprint) "
                "VALUES (:id, :org_id, 'SIEM_ALERT', 'TEST-FP', 'TEST', 'LOW', 'PENDING_REVIEW', NOW(), "
                "'{\"test\": true}'::jsonb, '{\"test\": true}'::jsonb, :fp)"
            ),
            {"id": alert_id, "org_id": default_org_id, "fp": fp1},
        )
        await session.commit()

        with pytest.raises(DBAPIError) as exc_info:
            await session.execute(
                text("UPDATE alerts SET dedup_fingerprint = :fp2 WHERE id = :id"),
                {"id": alert_id, "fp2": fp2},
            )
            await session.commit()

        assert "alerts.dedup_fingerprint is immutable" in str(exc_info.value)


@pytest.mark.asyncio
async def test_audit_log_database_tampering_prevented(default_org_id: str):
    """
    PRIORITY 5 VERIFICATION:
    PostgreSQL triggers strictly prevent UPDATE or DELETE on audit_logs.
    """
    async with AsyncSessionLocal() as session:
        audit_id = uuid.uuid4()
        await session.execute(
            text(
                "INSERT INTO audit_logs (id, org_id, action, resource_type, resource_id) "
                "VALUES (:id, :org_id, 'TEST_ACTION', 'ALERT', 'test-123')"
            ),
            {"id": audit_id, "org_id": default_org_id},
        )
        await session.commit()

        # 1. Attempt UPDATE -> must fail (blocked by least-privilege permission or trigger)
        with pytest.raises(DBAPIError) as exc_update:
            await session.execute(
                text("UPDATE audit_logs SET action = 'TAMPERED' WHERE id = :id"),
                {"id": audit_id},
            )
            await session.commit()
        assert "cannot be updated" in str(exc_update.value) or "permission denied" in str(exc_update.value).lower()
        await session.rollback()

        # 2. Attempt DELETE -> must fail (blocked by least-privilege permission or trigger)
        with pytest.raises(DBAPIError) as exc_delete:
            await session.execute(
                text("DELETE FROM audit_logs WHERE id = :id"),
                {"id": audit_id},
            )
            await session.commit()
        assert "cannot be deleted" in str(exc_delete.value) or "permission denied" in str(exc_delete.value).lower()


@pytest.mark.asyncio
async def test_audit_log_not_cascade_deleted_on_org_delete():
    """
    PRIORITY 5 VERIFICATION:
    Foreign key constraint ON DELETE RESTRICT prevents an organization from being
    deleted if audit logs reference it.
    """
    temp_org_id = str(uuid.uuid4())
    audit_id = uuid.uuid4()
    from sqlalchemy.ext.asyncio import create_async_engine
    migration_engine = create_async_engine(settings.MIGRATION_DATABASE_URL)

    async with migration_engine.connect() as conn:
        # Create temp organization
        await conn.execute(
            text("INSERT INTO organizations (id, name, slug) VALUES (:id, :name, :slug)"),
            {"id": temp_org_id, "name": "Temp Org", "slug": f"temp-{temp_org_id[:6]}"},
        )
        # Create audit log referencing temp organization
        await conn.execute(
            text(
                "INSERT INTO audit_logs (id, org_id, action, resource_type, resource_id) "
                "VALUES (:id, :org_id, 'ORG_CREATED', 'ORGANIZATION', 'test-org-res')"
            ),
            {"id": audit_id, "org_id": temp_org_id},
        )
        await conn.commit()

        # Attempt to delete organization as privileged role -> must fail with foreign key violation
        with pytest.raises(DBAPIError) as exc_info:
            await conn.execute(
                text("DELETE FROM organizations WHERE id = :id"),
                {"id": temp_org_id},
            )
            await conn.commit()

        assert "foreign key constraint" in str(exc_info.value).lower()

    await migration_engine.dispose()


@pytest.mark.asyncio
async def test_read_access_audit_logging(client: AsyncClient, auth_headers: dict, default_org_id: str):
    """
    PRIORITY 5 VERIFICATION:
    Accessing an individual alert records an 'ALERT_ACCESSED' audit log entry.
    """
    # 1. Ingest an alert
    ingest_res = await client.post(
        "/api/alerts/ingest",
        json={
            "source_type": "SIEM_ALERT",
            "source_identifier": f"AUDIT-READ-{uuid.uuid4().hex[:6]}",
            "event_type": "AUDIT_READ_CHECK",
            "source_severity": "LOW",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        },
        headers=auth_headers,
    )
    assert ingest_res.status_code == 201
    alert_id = ingest_res.json()["id"]

    # 2. Read the alert
    get_res = await client.get(f"/api/alerts/{alert_id}", headers=auth_headers)
    assert get_res.status_code == 200

    # 3. Verify audit log entry exists
    async with AsyncSessionLocal() as session:
        stmt = text(
            "SELECT action, resource_type, resource_id FROM audit_logs "
            "WHERE resource_id = :aid AND action = 'ALERT_ACCESSED'"
        )
        result = await session.execute(stmt, {"aid": alert_id})
        log = result.first()
        assert log is not None
        assert log[0] == "ALERT_ACCESSED"
        assert log[1] == "ALERT"
        assert log[2] == alert_id


@pytest.mark.asyncio
async def test_csv_lossless_preservation_and_batch_linkage(
    client: AsyncClient, default_org_id: str, auth_headers: dict
):
    """
    PRIORITY 6 VERIFICATION:
    CSV raw content is stored losslessly in csv_imports table with SHA-256 hash,
    and ingested alerts reference the batch_id.
    """
    u1 = f"CSV-PRESERVE-{uuid.uuid4().hex[:6]}"
    csv_raw = (
        "source_type,source_identifier,event_type,source_severity,timestamp\n"
        f"SIEM_ALERT,{u1},BRUTE_FORCE,HIGH,2026-11-14T02:00:00Z\n"
    )
    expected_hash = hashlib.sha256(csv_raw.encode("utf-8")).hexdigest()

    headers = {**auth_headers, "Content-Type": "text/plain"}
    res = await client.post("/api/alerts/import/csv", content=csv_raw, headers=headers)
    assert res.status_code == 200
    batch_id = res.json()["batch_id"]

    # Verify csv_imports database record
    async with AsyncSessionLocal() as session:
        stmt = text("SELECT raw_content, file_hash_sha256, ingested_count FROM csv_imports WHERE id = :id")
        result = await session.execute(stmt, {"id": batch_id})
        row = result.first()
        assert row is not None
        assert row[0] == csv_raw
        assert row[1] == expected_hash
        assert row[2] == 1

        # Verify alert batch_id foreign key
        stmt_alert = text("SELECT batch_id FROM alerts WHERE source_identifier = :sid")
        res_alert = await session.execute(stmt_alert, {"sid": u1})
        alert_row = res_alert.first()
        assert alert_row is not None
        assert str(alert_row[0]) == batch_id


@pytest.mark.asyncio
async def test_oversized_payload_rejected(client: AsyncClient, auth_headers: dict):
    """
    PRIORITY 7 VERIFICATION:
    Request payloads exceeding MAX_REQUEST_BODY_BYTES are rejected with HTTP 413.
    """
    large_payload = {"padding": "X" * (settings.MAX_REQUEST_BODY_BYTES + 1024)}
    res = await client.post("/api/alerts/ingest", json=large_payload, headers=auth_headers)
    assert res.status_code == 413
    assert res.json()["error"] == "PAYLOAD_TOO_LARGE"
    assert "Request body exceeds maximum allowed size" in res.json()["message"]
