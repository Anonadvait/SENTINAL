import uuid
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_duplicate_ingestion_rejection(
    client: AsyncClient, sample_failed_auth: dict, default_org_id: str, auth_headers: dict
):
    """Verifies that attempting to ingest an exact duplicate alert returns HTTP 409 Conflict."""
    unique_id = f"DEDUP-{uuid.uuid4().hex[:8]}"
    payload = dict(sample_failed_auth)
    payload["source_identifier"] = unique_id

    # 1. First ingestion must succeed
    res1 = await client.post(
        "/api/alerts/ingest",
        json=payload,
        headers=auth_headers,
    )
    assert res1.status_code == 201
    first_alert_id = res1.json()["id"]

    # 2. Second ingestion with identical payload for same org must fail with 409
    res2 = await client.post(
        "/api/alerts/ingest",
        json=payload,
        headers=auth_headers,
    )
    assert res2.status_code == 409
    data = res2.json()
    assert data["error"] == "DUPLICATE_ALERT"
    assert data["details"]["source_identifier"] == unique_id
    assert data["details"]["existing_alert_id"] == first_alert_id
