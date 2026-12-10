import csv
import hashlib
import io
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Union
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import DuplicateAlertException
from app.models.csv_import import CSVImport
from app.models.audit_log import AuditLog
from app.models.user import User
from app.schemas.alert import AlertIngestRequest, CSVImportSummary, SourceType
from app.services.ingestion import ingest_alert


def parse_timestamp_flexible(ts_str: str) -> datetime:
    """Parses various timestamp representations from CSV rows."""
    if not ts_str or not ts_str.strip():
        return datetime.now(timezone.utc)

    cleaned = ts_str.strip().replace("Z", "+00:00")
    formats = [
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(cleaned, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue

    return datetime.now(timezone.utc)


async def import_alerts_from_csv(
    session: AsyncSession,
    csv_data: Union[bytes, str],
    org_id: uuid.UUID,
    user: Optional[User] = None,
    filename: str = "import.csv",
    client_ip: Optional[str] = None,
) -> CSVImportSummary:
    """
    Losslessly archives the original CSV upload in `csv_imports` (preserving exact bytes,
    encoding, line endings, and byte-level SHA-256), parses each alert row,
    and ingests them with batch traceability.
    """
    if isinstance(csv_data, bytes):
        raw_bytes = csv_data
        raw_content = raw_bytes.decode("utf-8-sig", errors="replace")
    else:
        raw_content = csv_data
        raw_bytes = csv_data.encode("utf-8")

    file_hash = hashlib.sha256(raw_bytes).hexdigest()
    file_size = len(raw_bytes)

    # 1. Lossless byte-for-byte repository persistence
    batch = CSVImport(
        id=uuid.uuid4(),
        org_id=org_id,
        uploaded_by=user.id if user else None,
        filename=filename,
        file_hash_sha256=file_hash,
        raw_bytes=raw_bytes,  # Exact original uploaded bytes
        raw_content=raw_content,
        file_size_bytes=file_size,
        total_rows=0,
        ingested_count=0,
        duplicate_count=0,
        error_count=0,
        created_at=datetime.now(timezone.utc),
    )
    session.add(batch)
    await session.flush()

    # 2. Parse CSV rows
    reader = csv.DictReader(io.StringIO(raw_content.strip()))
    total = 0
    ingested = 0
    duplicates = 0
    errors: List[Dict[str, Any]] = []

    for row_idx, row in enumerate(reader, start=1):
        total += 1
        try:
            raw_details_dict = {}
            if "raw_details" in row and row["raw_details"]:
                try:
                    raw_details_dict = json.loads(row["raw_details"])
                except Exception:
                    raw_details_dict = {"unparsed_text": row["raw_details"]}

            source_type_val = row.get("source_type", "MANUAL_UPLOAD").strip()
            try:
                source_type = SourceType(source_type_val)
            except ValueError:
                source_type = SourceType.MANUAL_UPLOAD

            ts = parse_timestamp_flexible(
                row.get("timestamp", datetime.now(timezone.utc).isoformat())
            )

            alert_in = AlertIngestRequest(
                source_type=source_type,
                source_identifier=row.get(
                    "source_identifier", f"CSV-{uuid.uuid4().hex[:8]}"
                ).strip(),
                event_type=row.get("event_type", "GENERIC_EVENT").strip(),
                source_severity=row.get("source_severity", "MEDIUM").strip(),
                timestamp=ts,
                source_ip=row.get("source_ip") or None,
                destination_ip=row.get("destination_ip") or None,
                hostname=row.get("hostname") or None,
                username=row.get("username") or None,
                device_info={},
                user_info={},
                raw_details=raw_details_dict,
            )

            await ingest_alert(
                session=session,
                alert_in=alert_in,
                raw_body=dict(row),
                org_id=org_id,
                user=user,
                client_ip=client_ip,
                batch_id=batch.id,
            )
            ingested += 1

        except DuplicateAlertException:
            duplicates += 1
        except Exception as e:
            errors.append({"row": row_idx, "error": str(e), "data": row})

    # 3. Update batch summary counts
    batch.total_rows = total
    batch.ingested_count = ingested
    batch.duplicate_count = duplicates
    batch.error_count = len(errors)

    # 4. Audit the bulk import event
    audit_batch = AuditLog(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id if user else None,
        action="CSV_IMPORT_EXECUTED",
        resource_type="CSV_IMPORT",
        resource_id=str(batch.id),
        ip_address=client_ip,
        payload={
            "filename": filename,
            "file_hash_sha256": file_hash,
            "file_size_bytes": file_size,
            "total_rows": total,
            "ingested_count": ingested,
            "duplicate_count": duplicates,
            "error_count": len(errors),
        },
    )
    session.add(audit_batch)
    await session.commit()

    return CSVImportSummary(
        total_rows=total,
        ingested=ingested,
        duplicates=duplicates,
        errors=errors,
        batch_id=batch.id,
    )
