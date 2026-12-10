import uuid
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_ingest_failed_auth(client: AsyncClient, sample_failed_auth: dict, auth_headers: dict):
    """Verifies successful ingestion of Failed Authentication alert with authentication."""
    payload = dict(sample_failed_auth)
    payload["source_identifier"] = f"TEST-AUTH-{uuid.uuid4().hex[:8]}"

    response = await client.post(
        "/api/alerts/ingest",
        json=payload,
        headers=auth_headers,
    )
    assert response.status_code == 201
    data = response.json()
    assert data["source_type"] == "SIEM_ALERT"
    assert data["source_identifier"] == payload["source_identifier"]
    assert data["event_type"] == "AUTHENTICATION_FAILURE"
    assert data["source_severity"] == "MEDIUM"
    assert data["status"] == "PENDING_REVIEW"
    assert data["source_ip"] == "192.168.1.105"
    assert data["username"] == "jdoe"
    assert "raw_alert" in data
    assert "normalized_data" in data


@pytest.mark.asyncio
async def test_ingest_powershell_execution(client: AsyncClient, sample_powershell: dict, auth_headers: dict):
    """Verifies successful ingestion of Suspicious PowerShell Execution alert with authentication."""
    payload = dict(sample_powershell)
    payload["source_identifier"] = f"TEST-PS-{uuid.uuid4().hex[:8]}"

    response = await client.post(
        "/api/alerts/ingest",
        json=payload,
        headers=auth_headers,
    )
    assert response.status_code == 201
    data = response.json()
    assert data["source_type"] == "EDR_ALERT"
    assert data["source_identifier"] == payload["source_identifier"]
    assert data["source_severity"] == "HIGH"
    assert data["status"] == "PENDING_REVIEW"
    assert data["hostname"] == "FIN-LPT-009.corp.internal"
    assert data["normalized_data"]["normalized_severity"] == "HIGH"


@pytest.mark.asyncio
async def test_ingest_unusual_dns(client: AsyncClient, sample_unusual_dns: dict, auth_headers: dict):
    """Verifies successful ingestion of Unusual DNS Activity alert with authentication."""
    payload = dict(sample_unusual_dns)
    payload["source_identifier"] = f"TEST-DNS-{uuid.uuid4().hex[:8]}"

    response = await client.post(
        "/api/alerts/ingest",
        json=payload,
        headers=auth_headers,
    )
    assert response.status_code == 201
    data = response.json()
    assert data["source_type"] == "FIREWALL_ALERT"
    assert data["event_type"] == "UNUSUAL_DNS_ACTIVITY"
    assert data["status"] == "PENDING_REVIEW"
    assert data["destination_ip"] == "8.8.8.8"


@pytest.mark.asyncio
async def test_ingest_multi_failed_logins(client: AsyncClient, sample_multi_logins: dict, auth_headers: dict):
    """Verifies successful ingestion of Multiple Failed Login Attempts alert with authentication."""
    payload = dict(sample_multi_logins)
    payload["source_identifier"] = f"TEST-MFA-{uuid.uuid4().hex[:8]}"

    response = await client.post(
        "/api/alerts/ingest",
        json=payload,
        headers=auth_headers,
    )
    assert response.status_code == 201
    data = response.json()
    assert data["source_type"] == "SIEM_ALERT"
    assert data["event_type"] == "MULTIPLE_FAILED_LOGINS"
    assert data["source_severity"] == "CRITICAL"
    assert data["status"] == "PENDING_REVIEW"
    assert data["normalized_data"]["normalized_severity"] == "CRITICAL"


@pytest.mark.asyncio
async def test_ingest_suspicious_network(client: AsyncClient, sample_suspicious_network: dict, auth_headers: dict):
    """Verifies successful ingestion of Suspicious Network Connection alert with authentication."""
    payload = dict(sample_suspicious_network)
    payload["source_identifier"] = f"TEST-NET-{uuid.uuid4().hex[:8]}"

    response = await client.post(
        "/api/alerts/ingest",
        json=payload,
        headers=auth_headers,
    )
    assert response.status_code == 201
    data = response.json()
    assert data["source_type"] == "FIREWALL_ALERT"
    assert data["event_type"] == "SUSPICIOUS_NETWORK_CONNECTION"
    assert data["status"] == "PENDING_REVIEW"
    assert data["destination_ip"] == "198.51.100.77"
