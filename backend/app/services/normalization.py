import copy
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from app.schemas.common import Severity, SourceType


SEVERITY_MAP: Dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "crit": Severity.CRITICAL,
    "fatal": Severity.CRITICAL,
    "high": Severity.HIGH,
    "hi": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "med": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "low": Severity.LOW,
    "lo": Severity.LOW,
    "informational": Severity.LOW,
    "info": Severity.LOW,
    "notice": Severity.LOW,
}


def normalize_severity(raw_severity: str) -> Severity:
    """Maps various source severity representations to the standard Sentinel Severity enum."""
    if not raw_severity:
        return Severity.UNKNOWN

    cleaned = str(raw_severity).strip().lower()
    return SEVERITY_MAP.get(cleaned, Severity.UNKNOWN)


def normalize_alert_payload(
    raw_payload: Dict[str, Any],
    source_type: SourceType,
    source_identifier: str,
    event_type: str,
    source_severity: str,
    event_time: datetime,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Produces normalized alert data while ensuring the original raw payload is preserved verbatim.

    Returns:
        (immutable_raw_copy, normalized_dict)
    """
    # Defensive deepcopy to guarantee the original data is never modified
    preserved_raw = copy.deepcopy(raw_payload)

    # Standardize UTC ISO timestamp strings
    now_utc = datetime.now(timezone.utc).isoformat()
    if event_time.tzinfo is None:
        event_time_utc = event_time.replace(tzinfo=timezone.utc).isoformat()
    else:
        event_time_utc = event_time.astimezone(timezone.utc).isoformat()

    # Normalize network fields
    src_ip = raw_payload.get("source_ip")
    dst_ip = raw_payload.get("destination_ip")
    network_data = {
        "source_ip": str(src_ip).strip() if src_ip else None,
        "destination_ip": str(dst_ip).strip() if dst_ip else None,
        "source_port": raw_payload.get("source_port") or (raw_payload.get("raw_details") or {}).get("source_port"),
        "destination_port": raw_payload.get("destination_port") or (raw_payload.get("raw_details") or {}).get("dest_port"),
        "protocol": raw_payload.get("protocol") or (raw_payload.get("raw_details") or {}).get("protocol"),
    }

    # Normalize host fields
    hostname = raw_payload.get("hostname")
    host_data = {
        "hostname": str(hostname).strip() if hostname else None,
        "device_info": raw_payload.get("device_info") or {},
    }

    # Normalize user fields
    username = raw_payload.get("username")
    user_data = {
        "username": str(username).strip() if username else None,
        "user_info": raw_payload.get("user_info") or {},
    }

    # Additional attributes
    additional = raw_payload.get("raw_details") or {}

    normalized_data = {
        "schema_version": "1.0",
        "source_type": source_type.value,
        "source_identifier": source_identifier,
        "event_type": event_type.strip().upper(),
        "normalized_severity": normalize_severity(source_severity).value,
        "source_severity": source_severity.strip(),
        "event_timestamp": event_time_utc,
        "ingested_at": now_utc,
        "network": network_data,
        "host": host_data,
        "user": user_data,
        "additional_attributes": additional,
    }

    return preserved_raw, normalized_data

