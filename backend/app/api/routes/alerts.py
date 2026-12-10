import json
import uuid
from typing import Any, Dict, List, Optional
from fastapi import (
    APIRouter,
    Body,
    Depends,
    File,
    HTTPException,
    Query,
    Request,
    UploadFile,
    status,
)
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    get_client_ip,
    get_current_user,
    get_verified_org_id,
    require_role,
)
from app.config import settings
from app.core.exceptions import ResourceNotFoundException
from app.core.rate_limiter import limiter
from app.database import get_db
from app.models.alert import Alert
from app.models.audit_log import AuditLog
from app.models.user import User
from app.schemas.alert import (
    AlertIngestRequest,
    AlertListResponse,
    AlertResponse,
    CSVImportSummary,
)
from app.schemas.common import SourceType
from app.services.csv_importer import import_alerts_from_csv
from app.services.ingestion import ingest_alert

router = APIRouter(prefix="/alerts", tags=["Alerts"])


@router.post(
    "/ingest",
    response_model=AlertResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest a security alert",
    description="Validates, normalizes, and ingests a raw security alert. Preserves the original raw payload verbatim with database-level immutability.",
)
async def ingest_alert_endpoint(
    request: Request,
    raw_payload: Dict[str, Any] = Body(
        ...,
        description="Verbatim alert payload from SIEM, EDR, Firewall, or manual source.",
    ),
    user: User = Depends(get_current_user),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> AlertResponse:
    client_ip = get_client_ip(request) or "unknown"

    # Enforce distributed Redis-backed rate limiting
    allowed, retry_after = await limiter.check_limit(
        key_identifier=f"{str(org_id)}:{client_ip}",
        action="ingest",
        max_requests=settings.RATE_LIMIT_INGEST_PER_MINUTE,
        window_seconds=60,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Ingestion rate limit exceeded. Please throttle submission rate. Retry after {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )

    # 1. Validate mandatory fields using Pydantic model
    try:
        validated_request = AlertIngestRequest.model_validate(raw_payload)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Alert schema validation failed: {str(e)}",
        )

    # 2. Ingest alert through service ensuring raw preservation & deduplication
    alert = await ingest_alert(
        session=session,
        alert_in=validated_request,
        raw_body=raw_payload,
        org_id=org_id,
        user=user,
        client_ip=client_ip,
    )

    return AlertResponse.model_validate(alert)


@router.get(
    "",
    response_model=AlertListResponse,
    summary="List ingested alerts",
    description="Retrieves a paginated list of alerts for the authenticated organization. Audits the query access.",
)
async def list_alerts_endpoint(
    request: Request,
    source_type: Optional[SourceType] = Query(None, description="Filter by source type"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    status_filter: Optional[str] = Query(None, alias="status", description="Filter by review status"),
    event_type: Optional[str] = Query(None, description="Filter by event type"),
    search: Optional[str] = Query(None, description="Search by hostname, username, IP, or identifier"),
    limit: int = Query(50, ge=1, le=200, description="Items per page"),
    offset: int = Query(0, ge=0, description="Page offset"),
    user: User = Depends(get_current_user),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> AlertListResponse:
    base_query = select(Alert).where(Alert.org_id == org_id)

    if source_type:
        base_query = base_query.where(Alert.source_type == source_type.value)
    if severity:
        base_query = base_query.where(
            or_(
                Alert.source_severity.ilike(severity.strip()),
                Alert.normalized_data["normalized_severity"].as_string().ilike(severity.strip()),
            )
        )
    if status_filter:
        base_query = base_query.where(Alert.status == status_filter.strip())
    if event_type:
        base_query = base_query.where(Alert.event_type.ilike(f"%{event_type.strip()}%"))
    if search:
        search_pattern = f"%{search.strip()}%"
        base_query = base_query.where(
            or_(
                Alert.hostname.ilike(search_pattern),
                Alert.username.ilike(search_pattern),
                Alert.source_ip.ilike(search_pattern),
                Alert.destination_ip.ilike(search_pattern),
                Alert.source_identifier.ilike(search_pattern),
                Alert.event_type.ilike(search_pattern),
            )
        )

    count_query = select(func.count()).select_from(base_query.subquery())
    total_res = await session.execute(count_query)
    total = total_res.scalar() or 0

    fetch_query = (
        base_query.order_by(Alert.timestamp.desc(), Alert.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    result = await session.execute(fetch_query)
    items = result.scalars().all()

    # Audit list read access
    client_ip = get_client_ip(request)
    audit_list = AuditLog(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        action="ALERT_LIST_ACCESSED",
        resource_type="ALERT_LIST",
        resource_id=f"limit_{limit}_offset_{offset}",
        ip_address=client_ip,
        payload={
            "limit": limit,
            "offset": offset,
            "source_type": source_type.value if source_type else None,
            "severity": severity,
            "status": status_filter,
            "search": search,
            "returned_count": len(items),
            "total_matches": total,
        },
    )
    session.add(audit_list)
    await session.commit()

    return AlertListResponse(
        items=[AlertResponse.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/export",
    summary="Export alerts (RBAC Restricted)",
    description="Exports alert telemetry. Strictly restricted to administrative and lead analyst roles.",
)
async def export_alerts_endpoint(
    request: Request,
    format: str = Query("json", description="Export format: json"),
    limit: int = Query(1000, ge=1, le=5000),
    user: User = Depends(require_role(["admin", "lead_analyst"])),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
):
    stmt = (
        select(Alert)
        .where(Alert.org_id == org_id)
        .order_by(Alert.timestamp.desc())
        .limit(limit)
    )
    result = await session.execute(stmt)
    alerts = result.scalars().all()

    client_ip = get_client_ip(request)
    audit_export = AuditLog(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        action="ALERTS_EXPORTED",
        resource_type="ALERT_EXPORT",
        resource_id=f"export_{len(alerts)}_records",
        ip_address=client_ip,
        payload={
            "format": format,
            "exported_count": len(alerts),
            "role": user.role,
        },
    )
    session.add(audit_export)
    await session.commit()

    return [AlertResponse.model_validate(a) for a in alerts]


@router.get(
    "/{alert_id}",
    response_model=AlertResponse,
    summary="Get single alert",
    description="Retrieves a specific alert by ID. Audits access and enforces strict tenant isolation.",
)
async def get_alert_endpoint(
    request: Request,
    alert_id: uuid.UUID,
    user: User = Depends(get_current_user),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> AlertResponse:
    stmt = select(Alert).where(
        Alert.id == alert_id,
        Alert.org_id == org_id,
    )
    result = await session.execute(stmt)
    alert = result.scalar_one_or_none()

    if not alert:
        raise ResourceNotFoundException("Alert", str(alert_id))

    # Audit the read access to sensitive security alert telemetry
    client_ip = get_client_ip(request)
    audit_read = AuditLog(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        action="ALERT_ACCESSED",
        resource_type="ALERT",
        resource_id=str(alert.id),
        ip_address=client_ip,
        payload={
            "source_type": alert.source_type,
            "source_identifier": alert.source_identifier,
            "event_type": alert.event_type,
        },
    )
    session.add(audit_read)
    await session.commit()

    return AlertResponse.model_validate(alert)


@router.post(
    "/import/csv",
    response_model=CSVImportSummary,
    summary="Import alerts from CSV",
    description="Bulk import alerts losslessly with exact byte-for-byte raw preservation.",
)
async def import_csv_endpoint(
    request: Request,
    file: Optional[UploadFile] = File(None),
    raw_csv: Optional[str] = Body(None, media_type="text/plain"),
    user: User = Depends(get_current_user),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> CSVImportSummary:
    client_ip = get_client_ip(request) or "unknown"

    # Distributed rate limit on CSV batch imports
    allowed, retry_after = await limiter.check_limit(
        key_identifier=f"{str(org_id)}:{client_ip}",
        action="csv_import",
        max_requests=settings.RATE_LIMIT_CSV_PER_MINUTE,
        window_seconds=60,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"CSV import rate limit exceeded. Retry after {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )

    raw_bytes = b""
    filename = "upload.csv"
    if file:
        filename = file.filename or "upload.csv"
        raw_bytes = await file.read()
    elif raw_csv is not None:
        raw_bytes = raw_csv.encode("utf-8")
    else:
        raw_bytes = await request.body()

    if not raw_bytes or not raw_bytes.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="CSV content must not be empty. Provide either a multipart file or CSV body.",
        )

    summary = await import_alerts_from_csv(
        session=session,
        csv_data=raw_bytes,
        org_id=org_id,
        user=user,
        filename=filename,
        client_ip=client_ip,
    )
    return summary
