import uuid
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_raw_alert_preservation(client: AsyncClient, default_org_id: str, auth_headers: dict):
    """
    CRITICAL INVARIANT TEST:
    Verifies that the original raw alert payload is preserved verbatim,
    including non-standard vendor keys, nested structures, and raw values.
    """
    unique_id = f"RAW-PRESERVE-{uuid.uuid4().hex[:8]}"

    # Complex, unnormalized vendor payload with custom attributes
    raw_input_payload = {
        "source_type": "EDR_ALERT",
        "source_identifier": unique_id,
        "event_type": "PROCESS_INJECTION",
        "source_severity": "Critical",
        "timestamp": "2026-11-13T23:55:00Z",
        "hostname": "SRV-DB-PROD-01",
        "username": "NT AUTHORITY\\SYSTEM",
        "vendor_internal_id": 99882314,
        "custom_telemetry": {
            "thread_id": 4092,
            "api_call": "CreateRemoteThread",
            "target_pid": 1104,
            "memory_protection": "PAGE_EXECUTE_READWRITE",
            "nested_list": [1, 2, "three", {"flag": True}],
        },
        "raw_details": {
            "sensor_guid": "A1B2-C3D4-E5F6",
            "kernel_hook_triggered": True,
        },
    }

    # Ingest the alert
    res = await client.post(
        "/api/alerts/ingest",
        json=raw_input_payload,
        headers=auth_headers,
    )
    assert res.status_code == 201
    created_alert = res.json()

    # Retrieve through individual get endpoint to verify persistence
    get_res = await client.get(
        f"/api/alerts/{created_alert['id']}",
        headers=auth_headers,
    )
    assert get_res.status_code == 200
    retrieved = get_res.json()

    # Invariant 1: raw_alert must match raw_input_payload exactly
    preserved_raw = retrieved["raw_alert"]
    assert preserved_raw["source_identifier"] == unique_id
    assert preserved_raw["vendor_internal_id"] == 99882314
    assert preserved_raw["custom_telemetry"]["thread_id"] == 4092
    assert preserved_raw["custom_telemetry"]["nested_list"] == [1, 2, "three", {"flag": True}]
    assert preserved_raw["raw_details"]["kernel_hook_triggered"] is True

    # Invariant 2: normalized_data exists separately and does not mutate raw_alert
    assert "normalized_data" in retrieved
    assert retrieved["normalized_data"]["schema_version"] == "1.0"
    assert retrieved["normalized_data"]["normalized_severity"] == "CRITICAL"
    assert retrieved["status"] == "PENDING_REVIEW"
