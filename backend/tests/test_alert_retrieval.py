import uuid
import pytest
from httpx import AsyncClient
from app.core.security import create_access_token


@pytest.mark.asyncio
async def test_alert_retrieval_and_filtering(
    client: AsyncClient, sample_powershell: dict, auth_headers: dict
):
    """Verifies listing, filtering, and retrieving a specific alert by ID."""
    unique_id = f"RETRIEVE-PS-{uuid.uuid4().hex[:8]}"
    payload = dict(sample_powershell)
    payload["source_identifier"] = unique_id

    # 1. Ingest alert
    ingest_res = await client.post(
        "/api/alerts/ingest",
        json=payload,
        headers=auth_headers,
    )
    assert ingest_res.status_code == 201
    alert_id = ingest_res.json()["id"]

    # 2. Retrieve individual alert by ID
    get_res = await client.get(
        f"/api/alerts/{alert_id}",
        headers=auth_headers,
    )
    assert get_res.status_code == 200
    retrieved = get_res.json()
    assert retrieved["id"] == alert_id
    assert retrieved["source_identifier"] == unique_id
    assert retrieved["hostname"] == "FIN-LPT-009.corp.internal"

    # 3. Filter list by search query
    list_res = await client.get(
        f"/api/alerts?search={unique_id}",
        headers=auth_headers,
    )
    assert list_res.status_code == 200
    list_data = list_res.json()
    assert list_data["total"] >= 1
    matched = [item for item in list_data["items"] if item["id"] == alert_id]
    assert len(matched) == 1


@pytest.mark.asyncio
async def test_alert_retrieval_not_found(client: AsyncClient, auth_headers: dict):
    """Verifies 404 for non-existent alert."""
    non_existent = str(uuid.uuid4())
    res = await client.get(
        f"/api/alerts/{non_existent}",
        headers=auth_headers,
    )
    assert res.status_code == 404
    assert res.json()["error"] == "RESOURCE_NOT_FOUND"


@pytest.mark.asyncio
async def test_tenant_isolation_retrieval(
    client: AsyncClient, sample_unusual_dns: dict, auth_headers: dict
):
    """Verifies that an alert created in Org A cannot be retrieved by a user belonging to Org B."""
    payload = dict(sample_unusual_dns)
    payload["source_identifier"] = f"TENANT-ISO-{uuid.uuid4().hex[:8]}"

    # Ingest under default org
    ingest_res = await client.post(
        "/api/alerts/ingest",
        json=payload,
        headers=auth_headers,
    )
    assert ingest_res.status_code == 201
    alert_id = ingest_res.json()["id"]

    # User from another org (Org B)
    foreign_org_id = str(uuid.uuid4())
    foreign_user_id = str(uuid.uuid4())
    from sqlalchemy import text
    from app.database import AsyncSessionLocal
    from app.core.security import hash_password

    async with AsyncSessionLocal() as session:
        await session.execute(
            text("INSERT INTO organizations (id, name, slug) VALUES (:id, :name, :slug)"),
            {"id": foreign_org_id, "name": "Org B", "slug": f"org-b-{foreign_org_id[:6]}"},
        )
        await session.execute(
            text(
                "INSERT INTO users (id, org_id, email, full_name, role, hashed_password) "
                "VALUES (:id, :org_id, :email, :full_name, :role, :hashed_password)"
            ),
            {
                "id": foreign_user_id,
                "org_id": foreign_org_id,
                "email": f"analyst@{foreign_org_id[:6]}.local",
                "full_name": "Foreign Analyst",
                "role": "analyst",
                "hashed_password": hash_password("ValidPassword123!"),
            },
        )
        await session.commit()

    foreign_token = create_access_token(
        subject=foreign_user_id,
        org_id=foreign_org_id,
        role="analyst",
    )
    foreign_headers = {
        "Authorization": f"Bearer {foreign_token}",
        "X-Organization-ID": foreign_org_id,
    }

    res = await client.get(
        f"/api/alerts/{alert_id}",
        headers=foreign_headers,
    )
    # Must be 404 because within Org B's scope the alert does not exist
    assert res.status_code == 404
