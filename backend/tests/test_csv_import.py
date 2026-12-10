import uuid
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_csv_import_endpoint(client: AsyncClient, default_org_id: str, auth_headers: dict):
    """Verifies that bulk CSV alert import functions correctly with authentication and raw batch persistence."""
    u1 = f"CSV-TEST-{uuid.uuid4().hex[:8]}"
    u2 = f"CSV-TEST-{uuid.uuid4().hex[:8]}"

    # Clean CSV lines
    csv_lines = [
        "source_type,source_identifier,event_type,source_severity,timestamp,source_ip,destination_ip,hostname,username",
        f"SIEM_ALERT,{u1},AUTHENTICATION_FAILURE,MEDIUM,2026-11-13T20:10:00Z,192.168.1.50,10.0.0.5,DC01.corp.internal,asmith",
        f"EDR_ALERT,{u2},SUSPICIOUS_PROCESS_EXECUTION,HIGH,2026-11-13T20:15:30Z,10.0.3.12,,HR-PC-01.corp.internal,mross",
    ]
    csv_data = "\n".join(csv_lines)

    combined_headers = {**auth_headers, "Content-Type": "text/plain"}

    res = await client.post(
        "/api/alerts/import/csv",
        content=csv_data,
        headers=combined_headers,
    )
    assert res.status_code == 200, res.text
    summary = res.json()
    assert summary["total_rows"] == 2
    assert summary["ingested"] == 2
    assert summary["duplicates"] == 0
    assert len(summary["errors"]) == 0
    assert "batch_id" in summary

    # Test importing same CSV again -> should report 2 duplicates
    res2 = await client.post(
        "/api/alerts/import/csv",
        content=csv_data,
        headers=combined_headers,
    )
    assert res2.status_code == 200
    summary2 = res2.json()
    assert summary2["total_rows"] == 2
    assert summary2["ingested"] == 0
    assert summary2["duplicates"] == 2
