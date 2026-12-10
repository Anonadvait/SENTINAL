import json
import uuid
from typing import AsyncGenerator, Dict, Any
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.config import settings
from app.core.security import create_access_token
from app.main import app


@pytest_asyncio.fixture(scope="session")
async def client() -> AsyncGenerator[AsyncClient, None]:
    """Session-scoped Async HTTP test client."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture
def default_org_id() -> str:
    return settings.DEFAULT_ORG_ID


@pytest.fixture
def default_user_id() -> str:
    return settings.DEFAULT_USER_ID


@pytest.fixture
def auth_headers(default_org_id: str, default_user_id: str) -> Dict[str, str]:
    """Generates valid Bearer authentication headers for the default admin analyst."""
    token = create_access_token(
        subject=default_user_id,
        org_id=default_org_id,
        role="admin",
    )
    return {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": default_org_id,
    }


@pytest.fixture
def analyst_auth_headers(default_org_id: str) -> Dict[str, str]:
    """Generates valid Bearer authentication headers for a restricted analyst role."""
    token = create_access_token(
        subject="00000000-0000-0000-0000-000000000004",
        org_id=default_org_id,
        role="analyst",
    )
    return {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": default_org_id,
    }


@pytest.fixture
def lead_analyst_auth_headers(default_org_id: str, default_user_id: str) -> Dict[str, str]:
    """Generates valid Bearer authentication headers for a lead analyst role."""
    token = create_access_token(
        subject=default_user_id,
        org_id=default_org_id,
        role="lead_analyst",
    )
    return {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": default_org_id,
    }


@pytest.fixture
def sample_failed_auth() -> Dict[str, Any]:
    with open("sample-data/failed_auth.json", "r", encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def sample_powershell() -> Dict[str, Any]:
    with open("sample-data/powershell_exec.json", "r", encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def sample_unusual_dns() -> Dict[str, Any]:
    with open("sample-data/unusual_dns.json", "r", encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def sample_multi_logins() -> Dict[str, Any]:
    with open("sample-data/multi_failed_logins.json", "r", encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def sample_suspicious_network() -> Dict[str, Any]:
    with open("sample-data/suspicious_network.json", "r", encoding="utf-8") as f:
        return json.load(f)
