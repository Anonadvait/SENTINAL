import uuid
from typing import List, Optional
from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_client_ip, get_verified_org_id, require_role
from app.database import get_db
from app.models.audit_log import AuditLog
from app.models.user import User

router = APIRouter(prefix="/admin", tags=["Administration"])


class AuditLogResponse(BaseModel):
    id: uuid.UUID
    org_id: uuid.UUID
    user_id: Optional[uuid.UUID]
    action: str
    resource_type: str
    resource_id: str
    payload: dict
    ip_address: Optional[str]
    created_at: str

    model_config = {"from_attributes": True}


class AuditLogListResponse(BaseModel):
    items: List[dict]
    total: int
    limit: int
    offset: int


@router.get(
    "/audit-logs",
    response_model=AuditLogListResponse,
    summary="Review Tenant Audit Logs",
    description="Retrieves the immutable audit log stream. Strictly restricted to administrative role.",
)
async def review_audit_logs(
    request: Request,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    user: User = Depends(require_role(["admin"])),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> AuditLogListResponse:
    base_query = select(AuditLog).where(AuditLog.org_id == org_id)

    count_res = await session.execute(
        select(func.count()).select_from(base_query.subquery())
    )
    total = count_res.scalar() or 0

    query = (
        base_query.order_by(AuditLog.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    result = await session.execute(query)
    records = result.scalars().all()

    # Record review action in audit log
    client_ip = get_client_ip(request)
    audit_review = AuditLog(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        action="AUDIT_LOGS_REVIEWED",
        resource_type="AUDIT_LEDGER",
        resource_id=f"page_offset_{offset}_limit_{limit}",
        ip_address=client_ip,
        payload={"limit": limit, "offset": offset, "returned": len(records)},
    )
    session.add(audit_review)
    await session.commit()

    return AuditLogListResponse(
        items=[
            {
                "id": str(r.id),
                "org_id": str(r.org_id),
                "user_id": str(r.user_id) if r.user_id else None,
                "action": r.action,
                "resource_type": r.resource_type,
                "resource_id": r.resource_id,
                "payload": r.payload,
                "ip_address": r.ip_address,
                "created_at": r.created_at.isoformat(),
            }
            for r in records
        ],
        total=total,
        limit=limit,
        offset=offset,
    )

