import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import DuplicateAlertException
from app.core.logging import logger
from app.models.alert import Alert
from app.models.audit_log import AuditLog
from app.models.user import User
from app.schemas.alert import AlertIngestRequest
from app.schemas.common import AlertStatus
from app.services.normalization import normalize_alert_payload


def compute_payload_content_hash(raw_payload: Dict[str, Any]) -> str:
    """Computes a canonical SHA-256 hash of the payload content."""
    try:
        canonical_str = json.dumps(raw_payload, sort_keys=True, default=str)
    except Exception:
        canonical_str = str(raw_payload)
    return hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()[:16]


def compute_dedup_fingerprint(
    org_id: uuid.UUID,
    source_type: str,
    source_identifier: str,
    event_timestamp: datetime,
    event_type: str,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    hostname: Optional[str] = None,
    username: Optional[str] = None,
    payload_hash: Optional[str] = None,
) -> str:
    """
    Computes a semantically accurate SHA-256 fingerprint for transport-level idempotency
    and exact duplicate transmission prevention.

    Design Principles:
    1. A repeated rule ID or sequence number does NOT automatically reject a new event.
    2. Incorporates event timestamp (standardized UTC ISO string).
    3. Incorporates core network, host, and user telemetry.
    4. Incorporates material payload content hash.
    5. Preserves genuinely new events while rejecting exact retransmissions.
    """
    if event_timestamp.tzinfo is None:
        ts_utc = event_timestamp.replace(tzinfo=timezone.utc).isoformat()
    else:
        ts_utc = event_timestamp.astimezone(timezone.utc).isoformat()

    components = [
        str(org_id),
        source_type.strip().upper(),
        source_identifier.strip(),
        ts_utc,
        event_type.strip().upper(),
        (source_ip or "").strip(),
        (destination_ip or "").strip(),
        (hostname or "").strip().lower(),
        (username or "").strip().lower(),
        payload_hash or "",
    ]

    canonical_key = "|".join(components)
    return hashlib.sha256(canonical_key.encode("utf-8")).hexdigest()


async def ingest_alert(
    session: AsyncSession,
    alert_in: AlertIngestRequest,
    raw_body: Dict[str, Any],
    org_id: uuid.UUID,
    user: Optional[User] = None,
    client_ip: Optional[str] = None,
    batch_id: Optional[uuid.UUID] = None,
) -> Alert:
    """
    Ingests a single alert into Sentinel with full validation, normalization,
    and raw preservation.

    Invariants:
    1. raw_alert is preserved verbatim and protected by database triggers.
    2. Exact duplicate retransmissions for the same organization are rejected.
    3. Reused vendor IDs with distinct events or timestamps are accepted.
    4. Status is initialized to PENDING_REVIEW (never harmless or dismissed).
    5. Multi-tenant isolation is strictly verified.
    6. Audit logs record both successful ingestions and rejected duplicates.
    """
    payload_hash = compute_payload_content_hash(raw_body)
    fingerprint = compute_dedup_fingerprint(
        org_id=org_id,
        source_type=alert_in.source_type.value,
        source_identifier=alert_in.source_identifier,
        event_timestamp=alert_in.timestamp,
        event_type=alert_in.event_type,
        source_ip=alert_in.source_ip,
        destination_ip=alert_in.destination_ip,
        hostname=alert_in.hostname,
        username=alert_in.username,
        payload_hash=payload_hash,
    )

    # 1. Deduplication check (Exact delivery idempotency)
    stmt = select(Alert).where(
        Alert.org_id == org_id,
        Alert.dedup_fingerprint == fingerprint,
    )
    result = await session.execute(stmt)
    existing = result.scalar_one_or_none()

    if existing:
        # Audit the rejected duplicate attempt
        audit_rejection = AuditLog(
            id=uuid.uuid4(),
            org_id=org_id,
            user_id=user.id if user else None,
            action="ALERT_DUPLICATE_REJECTED",
            resource_type="ALERT",
            resource_id=str(existing.id),
            ip_address=client_ip,
            payload={
                "source_type": alert_in.source_type.value,
                "source_identifier": alert_in.source_identifier,
                "existing_alert_id": str(existing.id),
                "fingerprint": fingerprint,
            },
        )
        session.add(audit_rejection)
        await session.commit()

        logger.warning(
            f"Duplicate alert rejected: {alert_in.source_type.value}:{alert_in.source_identifier} for org {org_id}",
            extra={"structured_data": {"fingerprint": fingerprint, "existing_id": str(existing.id)}},
        )
        raise DuplicateAlertException(
            message=f"Duplicate alert: exact transmission of '{alert_in.source_type.value}' with identifier '{alert_in.source_identifier}' has already been ingested.",
            source_type=alert_in.source_type.value,
            source_identifier=alert_in.source_identifier,
            existing_alert_id=str(existing.id),
        )

    # 2. Normalize while preserving raw payload
    preserved_raw, normalized_dict = normalize_alert_payload(
        raw_payload=raw_body,
        source_type=alert_in.source_type,
        source_identifier=alert_in.source_identifier,
        event_type=alert_in.event_type,
        source_severity=alert_in.source_severity,
        event_time=alert_in.timestamp,
    )

    # 3. Instantiate Alert model
    alert = Alert(
        id=uuid.uuid4(),
        org_id=org_id,
        batch_id=batch_id,
        source_type=alert_in.source_type.value,
        source_identifier=alert_in.source_identifier,
        event_type=alert_in.event_type.strip().upper(),
        source_severity=alert_in.source_severity.strip(),
        timestamp=alert_in.timestamp,
        ingested_at=datetime.now(timezone.utc),
        source_ip=alert_in.source_ip,
        destination_ip=alert_in.destination_ip,
        hostname=alert_in.hostname,
        username=alert_in.username,
        device_info=alert_in.device_info or {},
        user_info=alert_in.user_info or {},
        raw_alert=preserved_raw,
        normalized_data=normalized_dict,
        dedup_fingerprint=fingerprint,
        status=AlertStatus.PENDING_REVIEW.value,  # Never harmless or dismissed!
    )

    session.add(alert)

    # 4. Record audit log
    audit_entry = AuditLog(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id if user else None,
        action="ALERT_INGESTED",
        resource_type="ALERT",
        resource_id=str(alert.id),
        ip_address=client_ip,
        payload={
            "source_type": alert.source_type,
            "source_identifier": alert.source_identifier,
            "event_type": alert.event_type,
            "severity": alert.source_severity,
            "fingerprint": fingerprint,
            "batch_id": str(batch_id) if batch_id else None,
        },
    )
    session.add(audit_entry)

    await session.commit()
    await session.refresh(alert)

    logger.info(
        f"Alert successfully ingested: {alert.id} ({alert.source_type}:{alert.source_identifier})",
        extra={"structured_data": {"alert_id": str(alert.id), "org_id": str(org_id)}},
    )

    return alert
