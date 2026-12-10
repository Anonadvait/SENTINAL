import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_reject_missing_source_identifier(client: AsyncClient, default_org_id: str, auth_headers: dict):
    """Verifies that an alert missing source_identifier is rejected with 422."""
    payload = {
        "source_type": "SIEM_ALERT",
        "event_type": "AUTHENTICATION_FAILURE",
        "source_severity": "MEDIUM",
        "timestamp": "2026-11-13T22:14:05Z",
    }
    response = await client.post(
        "/api/alerts/ingest",
        json=payload,
        headers=auth_headers,
    )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_reject_invalid_source_type(client: AsyncClient, default_org_id: str, auth_headers: dict):
    """Verifies that an alert with unknown source_type is rejected with 422."""
    payload = {
        "source_type": "UNKNOWN_VENDOR_ALERT",
        "source_identifier": "EVT-100",
        "event_type": "AUTHENTICATION_FAILURE",
        "source_severity": "MEDIUM",
        "timestamp": "2026-11-13T22:14:05Z",
    }
    response = await client.post(
        "/api/alerts/ingest",
        json=payload,
        headers=auth_headers,
    )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_reject_empty_string_fields(client: AsyncClient, default_org_id: str, auth_headers: dict):
    """Verifies that whitespace-only fields are rejected."""
    payload = {
        "source_type": "SIEM_ALERT",
        "source_identifier": "   ",
        "event_type": "AUTHENTICATION_FAILURE",
        "source_severity": "MEDIUM",
        "timestamp": "2026-11-13T22:14:05Z",
    }
    response = await client.post(
        "/api/alerts/ingest",
        json=payload,
        headers=auth_headers,
    )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_reject_invalid_timestamp(client: AsyncClient, default_org_id: str, auth_headers: dict):
    """Verifies that an unparseable timestamp is rejected with 422."""
    payload = {
        "source_type": "SIEM_ALERT",
        "source_identifier": "EVT-INVALID-TS",
        "event_type": "AUTHENTICATION_FAILURE",
        "source_severity": "MEDIUM",
        "timestamp": "not-a-timestamp",
    }
    response = await client.post(
        "/api/alerts/ingest",
        json=payload,
        headers=auth_headers,
    )
    assert response.status_code == 422
