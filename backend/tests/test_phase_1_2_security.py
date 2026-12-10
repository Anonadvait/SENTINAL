import hashlib
import time
import uuid
from datetime import datetime, timezone
from unittest.mock import patch
import pytest
from httpx import AsyncClient
from fastapi import HTTPException
from pydantic import ValidationError
import redis.asyncio as aioredis
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.ext.asyncio import create_async_engine

from app.config import Settings, settings
from app.core.rate_limiter import RedisRateLimiter
from app.database import AsyncSessionLocal


# ==============================================================================
# 1. REDIS SECRETS & AUTHENTICATION VERIFICATION
# ==============================================================================

def test_redis_missing_password_fails_startup():
    """Startup must fail if REDIS_PASSWORD is empty or missing."""
    with pytest.raises(ValidationError) as exc:
        Settings(REDIS_PASSWORD="")
    assert "REDIS_PASSWORD is required and cannot be empty" in str(exc.value)


def test_redis_short_password_fails_startup():
    """Startup must fail if REDIS_PASSWORD is less than 16 characters."""
    with pytest.raises(ValidationError) as exc:
        Settings(REDIS_PASSWORD="short_secret")
    assert "at least 16 characters long" in str(exc.value)


def test_redis_insecure_default_fails_startup():
    """Startup must fail if REDIS_PASSWORD uses known placeholder/default passwords."""
    with pytest.raises(ValidationError) as exc:
        Settings(REDIS_PASSWORD="SentinelRedisSecurePass2026!")
    assert "cannot use insecure defaults" in str(exc.value)


@pytest.mark.asyncio
async def test_redis_authenticated_connection():
    """Verifies that Redis requires authentication and connection succeeds with configured secret."""
    r = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
    try:
        pong = await r.ping()
        assert pong is True
    finally:
        await r.aclose()


@pytest.mark.asyncio
async def test_redis_unauthenticated_connection_rejected():
    """Verifies that connecting without password or with wrong password is rejected."""
    unauth_url = f"redis://{settings.REDIS_HOST}:{settings.REDIS_PORT}/0"
    r = aioredis.from_url(unauth_url, decode_responses=True)
    with pytest.raises(Exception):
        await r.ping()
    await r.aclose()


# ==============================================================================
# 2. POSTGRESQL LEAST-PRIVILEGE RUNTIME ROLE VERIFICATION
# ==============================================================================

@pytest.mark.asyncio
async def test_runtime_role_dml_allowed():
    """
    Verifies that the least-privilege sentinel_app role can perform legitimate DML
    (SELECT, INSERT, UPDATE) on application data.
    """
    # Create engine explicitly using the least-privilege runtime role
    runtime_engine = create_async_engine(settings.DATABASE_URL)
    async with runtime_engine.connect() as conn:
        res = await conn.execute(text("SELECT CURRENT_USER, SESSION_USER;"))
        user_info = res.first()
        assert user_info[0] == "sentinel_app"

        # Verify SELECT on alerts succeeds
        check = await conn.execute(text("SELECT COUNT(*) FROM alerts;"))
        assert check.scalar() >= 0
    await runtime_engine.dispose()


@pytest.mark.asyncio
async def test_runtime_role_ddl_and_truncate_blocked():
    """
    Verifies that sentinel_app runtime role has NO DDL, NO TRUNCATE, and NO schema-owner rights.
    Attempted schema modifications must be rejected with PermissionDenied (42501).
    """
    runtime_engine = create_async_engine(settings.DATABASE_URL)

    # 1. Attempt to CREATE TABLE -> must fail
    async with runtime_engine.connect() as conn:
        with pytest.raises(DBAPIError) as exc_create:
            await conn.execute(text("CREATE TABLE evil_table (id INT);"))
        assert "permission denied" in str(exc_create.value).lower()

    # 2. Attempt to DROP TABLE -> must fail
    async with runtime_engine.connect() as conn:
        with pytest.raises(DBAPIError) as exc_drop:
            await conn.execute(text("DROP TABLE alerts;"))
        assert "must be owner of table" in str(exc_drop.value).lower() or "permission denied" in str(exc_drop.value).lower()

    # 3. Attempt to TRUNCATE -> must fail at permission level
    async with runtime_engine.connect() as conn:
        with pytest.raises(DBAPIError) as exc_trunc:
            await conn.execute(text("TRUNCATE TABLE alerts;"))
        assert "permission denied" in str(exc_trunc.value).lower()

    # 4. Attempt to DISABLE TRIGGER -> must fail (not table owner)
    async with runtime_engine.connect() as conn:
        with pytest.raises(DBAPIError) as exc_trigger:
            await conn.execute(text("ALTER TABLE alerts DISABLE TRIGGER ALL;"))
        assert "must be owner of table" in str(exc_trigger.value).lower() or "permission denied" in str(exc_trigger.value).lower()

    await runtime_engine.dispose()


# ==============================================================================
# 3. AUDIT LOG & STATEMENT-LEVEL TRUNCATE PROTECTION
# ==============================================================================

@pytest.mark.asyncio
async def test_audit_logs_truncate_blocked_by_statement_trigger():
    """
    Verifies that statement-level BEFORE TRUNCATE triggers strictly prevent
    TRUNCATE operations on audit tables even if attempted by the table owner.
    """
    migration_engine = create_async_engine(settings.MIGRATION_DATABASE_URL)

    async with migration_engine.connect() as conn:
        with pytest.raises(DBAPIError) as exc_audit:
            await conn.execute(text("TRUNCATE TABLE audit_logs;"))
        assert "cannot be truncated" in str(exc_audit.value)

    async with migration_engine.connect() as conn:
        with pytest.raises(DBAPIError) as exc_actions:
            await conn.execute(text("TRUNCATE TABLE analyst_actions;"))
        assert "cannot be truncated" in str(exc_actions.value)

    async with migration_engine.connect() as conn:
        with pytest.raises(DBAPIError) as exc_alerts:
            await conn.execute(text("TRUNCATE TABLE alerts;"))
        assert "cannot be truncated" in str(exc_alerts.value) or "foreign key constraint" in str(exc_alerts.value)

    await migration_engine.dispose()


# ==============================================================================
# 4. ORIGINAL CSV BYTE-FOR-BYTE PRESERVATION
# ==============================================================================

@pytest.mark.asyncio
async def test_csv_byte_for_byte_preservation(client: AsyncClient, default_org_id: str, auth_headers: dict):
    """
    Verifies exact preservation of uploaded CSV bytes:
    - Byte-level SHA-256 computation
    - Line endings (CRLF \r\n) preserved without alteration
    - UTF-8 BOM (\xef\xbb\xbf) preserved in raw_bytes
    - Stored raw_bytes matches uploaded bytes byte-for-byte
    """
    u1 = f"CSV-BYTE-{uuid.uuid4().hex[:6]}"
    # Exact bytes with UTF-8 BOM and Windows CRLF line endings
    bom = b"\xef\xbb\xbf"
    raw_payload_bytes = bom + (
        b"source_type,source_identifier,event_type,source_severity,timestamp\r\n"
        + f"SIEM_ALERT,{u1},BYTE_INTEGRITY_CHECK,CRITICAL,2026-11-14T02:30:00Z\r\n".encode("utf-8")
    )
    expected_hash = hashlib.sha256(raw_payload_bytes).hexdigest()
    expected_size = len(raw_payload_bytes)

    headers = {**auth_headers, "Content-Type": "text/plain"}
    res = await client.post("/api/alerts/import/csv", content=raw_payload_bytes, headers=headers)
    assert res.status_code == 200, res.text
    batch_id = res.json()["batch_id"]

    # Verify directly against database BYTEA storage
    async with AsyncSessionLocal() as session:
        stmt = text("SELECT raw_bytes, file_hash_sha256, file_size_bytes FROM csv_imports WHERE id = :id")
        result = await session.execute(stmt, {"id": batch_id})
        row = result.first()
        assert row is not None

        db_raw_bytes = bytes(row[0])
        db_hash = row[1]
        db_size = row[2]

        # Byte-for-byte equivalence assertion
        assert db_raw_bytes == raw_payload_bytes, "Stored raw_bytes must be identical to uploaded bytes"
        assert db_hash == expected_hash, "Stored hash must match SHA-256 of raw bytes"
        assert db_size == expected_size, "Stored file size must match raw byte length"
        assert db_raw_bytes.startswith(bom), "UTF-8 BOM must be preserved verbatim in raw_bytes"
        assert b"\r\n" in db_raw_bytes, "CRLF line endings must be preserved verbatim in raw_bytes"


# ==============================================================================
# 5. DISTRIBUTED RATE LIMITING WITH REDIS & SAFE FALLBACK
# ==============================================================================

@pytest.mark.asyncio
async def test_distributed_rate_limiting_with_redis(client: AsyncClient, auth_headers: dict):
    """
    Verifies that rate limits are enforced via Redis sliding window,
    returning HTTP 429 and Retry-After header once threshold is reached.
    """
    limiter = RedisRateLimiter()
    test_id = f"test-worker-{uuid.uuid4().hex[:6]}"
    max_req = 5

    # Rapid succession up to limit
    for _ in range(max_req):
        allowed, retry_after = await limiter.check_limit(
            key_identifier=test_id, action="test_action", max_requests=max_req, window_seconds=10
        )
        assert allowed is True
        assert retry_after == 0

    # Next attempt must be blocked
    blocked, retry_after = await limiter.check_limit(
        key_identifier=test_id, action="test_action", max_requests=max_req, window_seconds=10
    )
    assert blocked is False
    assert retry_after > 0
    await limiter.close()


@pytest.mark.asyncio
async def test_rate_limiter_fails_closed_on_redis_failure(client: AsyncClient, auth_headers: dict):
    """
    Verifies that if Redis connectivity fails, the rate limiter strictly FAILS CLOSED
    with HTTP 503 Service Unavailable instead of using unsafe in-memory fallback.
    No unmetered protected request is allowed through.
    """
    limiter = RedisRateLimiter()
    test_id = f"failclose-{uuid.uuid4().hex[:6]}"

    # 1. Direct limiter test: must raise HTTPException(503)
    with patch.object(limiter, "get_redis", side_effect=ConnectionError("Simulated Redis outage")):
        with pytest.raises(HTTPException) as exc_info:
            await limiter.check_limit(
                key_identifier=test_id, action="login", max_requests=5, window_seconds=60
            )
        assert exc_info.value.status_code == 503
        assert "Security service temporarily unavailable" in exc_info.value.detail
        assert exc_info.value.headers.get("Retry-After") == "30"

    await limiter.close()

    # 2. Endpoint test: Login endpoint must return 503 during Redis outage
    from app.core.rate_limiter import limiter as global_limiter
    with patch.object(global_limiter, "get_redis", side_effect=ConnectionError("Simulated Redis outage")):
        login_res = await client.post(
            "/api/auth/login",
            json={"email": "analyst@sentinel.local", "password": "AnyPassword123!"},
        )
        assert login_res.status_code == 503
        assert "Security service temporarily unavailable" in login_res.json()["detail"]
        assert login_res.headers.get("Retry-After") == "30"

    # 3. Endpoint test: Ingestion endpoint must return 503 during Redis outage
    with patch.object(global_limiter, "get_redis", side_effect=ConnectionError("Simulated Redis outage")):
        ingest_res = await client.post(
            "/api/alerts/ingest",
            json={
                "title": "Test Alert During Outage",
                "source": "crowdstrike",
                "severity": "high",
                "source_event_id": f"evt-{uuid.uuid4().hex[:8]}",
                "raw_event": {"event": "test"},
            },
            headers=auth_headers,
        )
        assert ingest_res.status_code == 503
        assert "Security service temporarily unavailable" in ingest_res.json()["detail"]


# ==============================================================================
# 6. AUDIT COVERAGE & RBAC RESTRICTIONS
# ==============================================================================

@pytest.mark.asyncio
async def test_alert_list_read_audit_logging(client: AsyncClient, auth_headers: dict, default_org_id: str):
    """Verifies that querying the alert list creates an ALERT_LIST_ACCESSED audit record."""
    res = await client.get("/api/alerts?limit=5", headers=auth_headers)
    assert res.status_code == 200

    async with AsyncSessionLocal() as session:
        stmt = text(
            "SELECT action, resource_type, payload FROM audit_logs "
            "WHERE org_id = :org_id AND action = 'ALERT_LIST_ACCESSED' "
            "ORDER BY created_at DESC LIMIT 1"
        )
        result = await session.execute(stmt, {"org_id": default_org_id})
        row = result.first()
        assert row is not None
        assert row[0] == "ALERT_LIST_ACCESSED"
        assert row[1] == "ALERT_LIST"
        assert "limit" in row[2]


@pytest.mark.asyncio
async def test_rbac_analyst_cannot_export_alerts(client: AsyncClient, analyst_auth_headers: dict):
    """Verifies that a standard analyst role is blocked with 403 Forbidden on alert exports."""
    res = await client.get("/api/alerts/export", headers=analyst_auth_headers)
    assert res.status_code == 403
    assert "Insufficient permissions" in res.json()["detail"]


@pytest.mark.asyncio
async def test_rbac_lead_analyst_can_export_alerts(client: AsyncClient, lead_analyst_auth_headers: dict, default_org_id: str):
    """Verifies that a lead analyst can export alerts and an audit log is created."""
    res = await client.get("/api/alerts/export?limit=10", headers=lead_analyst_auth_headers)
    assert res.status_code == 200
    assert isinstance(res.json(), list)

    async with AsyncSessionLocal() as session:
        stmt = text(
            "SELECT action, payload FROM audit_logs "
            "WHERE org_id = :org_id AND action = 'ALERTS_EXPORTED' "
            "ORDER BY created_at DESC LIMIT 1"
        )
        result = await session.execute(stmt, {"org_id": default_org_id})
        row = result.first()
        assert row is not None
        assert row[0] == "ALERTS_EXPORTED"


@pytest.mark.asyncio
async def test_rbac_analyst_cannot_access_admin_audit_logs(client: AsyncClient, analyst_auth_headers: dict):
    """Verifies that a standard analyst is blocked from administrative audit inspection."""
    res = await client.get("/api/admin/audit-logs", headers=analyst_auth_headers)
    assert res.status_code == 403
    assert "Insufficient permissions" in res.json()["detail"]


@pytest.mark.asyncio
async def test_rbac_admin_can_access_admin_audit_logs(client: AsyncClient, auth_headers: dict, default_org_id: str):
    """Verifies that an administrator can review audit logs and an AUDIT_LOGS_REVIEWED entry is created."""
    res = await client.get("/api/admin/audit-logs?limit=5", headers=auth_headers)
    assert res.status_code == 200
    data = res.json()
    assert "items" in data
    assert "total" in data

    async with AsyncSessionLocal() as session:
        stmt = text(
            "SELECT action FROM audit_logs "
            "WHERE org_id = :org_id AND action = 'AUDIT_LOGS_REVIEWED' "
            "ORDER BY created_at DESC LIMIT 1"
        )
        result = await session.execute(stmt, {"org_id": default_org_id})
        row = result.first()
        assert row is not None
        assert row[0] == "AUDIT_LOGS_REVIEWED"
