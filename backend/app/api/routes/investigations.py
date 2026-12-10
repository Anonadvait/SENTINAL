import uuid
from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.deps import get_current_user, get_db, get_verified_org_id, require_role
from app.config import settings
from app.core.rate_limiter import limiter
from app.models.alert import Alert
from app.models.alert_group import AlertGroup
from app.models.analyst_action import AnalystAction
from app.models.audit_log import AuditLog
from app.models.group_member import GroupMember
from app.models.investigation_note import InvestigationNote
from app.models.user import User
from app.schemas.investigation import (
    InvestigationActionResponse,
    InvestigationAddAlertsRequest,
    InvestigationAddNoteRequest,
    InvestigationAssignRequest,
    InvestigationCreateRequest,
    InvestigationDetailResponse,
    InvestigationListResponse,
    InvestigationMemberAlertResponse,
    InvestigationMergeRequest,
    InvestigationNoteResponse,
    InvestigationSplitRequest,
    InvestigationStatus,
    InvestigationStatusUpdateRequest,
    InvestigationSummaryResponse,
    InvestigationUpdateRequest,
)

router = APIRouter(prefix="/investigations", tags=["Investigations"])


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"


# ==============================================================================
# 1. LIST INVESTIGATIONS
# ==============================================================================

@router.get(
    "",
    response_model=InvestigationListResponse,
    summary="List investigations",
    description="Retrieves paginated investigations for the authenticated tenant. Enforces strict isolation.",
)
async def list_investigations_endpoint(
    request: Request,
    status_filter: Optional[str] = Query(None, alias="status", description="Filter by status"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    lead_analyst_id: Optional[uuid.UUID] = Query(None, description="Filter by assigned analyst"),
    search: Optional[str] = Query(None, description="Search title or description"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    user: User = Depends(require_role(["analyst", "lead_analyst", "admin"])),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> InvestigationListResponse:
    base_query = select(AlertGroup).where(AlertGroup.org_id == org_id)

    if status_filter:
        base_query = base_query.where(AlertGroup.status == status_filter.strip().upper())
    if severity:
        base_query = base_query.where(AlertGroup.severity == severity.strip().upper())
    if lead_analyst_id:
        base_query = base_query.where(AlertGroup.lead_analyst_id == lead_analyst_id)
    if search:
        search_pattern = f"%{search.strip()}%"
        base_query = base_query.where(
            or_(
                AlertGroup.title.ilike(search_pattern),
                AlertGroup.description.ilike(search_pattern),
            )
        )

    # Count total matching
    count_query = select(func.count()).select_from(base_query.subquery())
    total_res = await session.execute(count_query)
    total = total_res.scalar() or 0

    # Fetch items with lead_analyst loaded
    fetch_query = (
        base_query.options(selectinload(AlertGroup.lead_analyst))
        .order_by(AlertGroup.updated_at.desc(), AlertGroup.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    result = await session.execute(fetch_query)
    groups = result.scalars().all()

    # Get member count for each group efficiently
    group_ids = [g.id for g in groups]
    counts_map = {}
    if group_ids:
        count_stmt = (
            select(GroupMember.group_id, func.count(GroupMember.alert_id))
            .where(GroupMember.group_id.in_(group_ids))
            .group_by(GroupMember.group_id)
        )
        count_res = await session.execute(count_stmt)
        for gid, cnt in count_res.all():
            counts_map[gid] = cnt

    items = [
        InvestigationSummaryResponse(
            id=g.id,
            title=g.title,
            description=g.description,
            status=g.status,
            severity=g.severity,
            lead_analyst_id=g.lead_analyst_id,
            lead_analyst_name=g.lead_analyst.full_name if g.lead_analyst else None,
            member_count=counts_map.get(g.id, 0),
            created_at=g.created_at,
            updated_at=g.updated_at,
        )
        for g in groups
    ]

    return InvestigationListResponse(items=items, total=total, limit=limit, offset=offset)


# ==============================================================================
# 2. CREATE INVESTIGATION
# ==============================================================================

@router.post(
    "",
    response_model=InvestigationDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create new investigation",
    description="Creates a new investigation container and optionally links initial alerts.",
)
async def create_investigation_endpoint(
    request: Request,
    payload: InvestigationCreateRequest,
    user: User = Depends(require_role(["analyst", "lead_analyst", "admin"])),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> InvestigationDetailResponse:
    client_ip = get_client_ip(request)

    # Rate limiting on investigation creation
    allowed, retry_after = await limiter.check_limit(
        key_identifier=f"{org_id}:{user.id}",
        action="investigation_create",
        max_requests=60,
        window_seconds=60,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded. Retry after {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )

    # Validate lead analyst assignment permissions & organization membership
    if payload.lead_analyst_id:
        if user.role not in ["lead_analyst", "admin"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions: role '{user.role}' cannot assign lead analysts.",
            )
        analyst_check = await session.execute(
            select(User).where(User.id == payload.lead_analyst_id, User.org_id == org_id)
        )
        if not analyst_check.scalar_one_or_none():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Assigned lead analyst not found in your organization.",
            )

    # Create investigation
    now = datetime.now(timezone.utc)
    inv = AlertGroup(
        id=uuid.uuid4(),
        org_id=org_id,
        title=payload.title.strip(),
        description=payload.description.strip() if payload.description else None,
        status="OPEN",
        severity=payload.severity.strip().upper(),
        lead_analyst_id=payload.lead_analyst_id,
        created_at=now,
        updated_at=now,
    )
    session.add(inv)
    await session.flush()

    # Link initial alerts if provided (with tenant isolation check)
    initial_alerts_res: List[InvestigationMemberAlertResponse] = []
    if payload.alert_ids:
        # Verify all alerts belong to the same tenant
        stmt = select(Alert).where(Alert.id.in_(payload.alert_ids), Alert.org_id == org_id)
        verified_alerts = (await session.execute(stmt)).scalars().all()
        verified_ids = {a.id for a in verified_alerts}

        for alert in verified_alerts:
            member = GroupMember(
                group_id=inv.id,
                alert_id=alert.id,
                added_at=now,
                added_by=user.id,
                reason="Initial creation association",
            )
            session.add(member)
            initial_alerts_res.append(
                InvestigationMemberAlertResponse(
                    id=alert.id,
                    source_type=alert.source_type,
                    source_identifier=alert.source_identifier,
                    event_type=alert.event_type,
                    source_severity=alert.source_severity,
                    timestamp=alert.timestamp,
                    hostname=alert.hostname,
                    source_ip=alert.source_ip,
                    destination_ip=alert.destination_ip,
                    status=alert.status,
                    added_at=now,
                    added_by=user.id,
                    reason="Initial creation association",
                )
            )

    # Audit logging
    audit = AuditLog(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        action="INVESTIGATION_CREATED",
        resource_type="INVESTIGATION",
        resource_id=str(inv.id),
        ip_address=client_ip,
        payload={
            "title": inv.title,
            "severity": inv.severity,
            "initial_alerts_count": len(initial_alerts_res),
            "lead_analyst_id": str(inv.lead_analyst_id) if inv.lead_analyst_id else None,
        },
    )
    session.add(audit)

    # Record creation analyst action
    action = AnalystAction(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        target_type="ALERT_GROUP",
        target_id=inv.id,
        action_type="CREATE",
        reason="Investigation initiated",
        metadata_={"title": inv.title, "initial_alerts": len(initial_alerts_res)},
        created_at=now,
    )
    session.add(action)

    await session.commit()
    await session.refresh(inv)

    return InvestigationDetailResponse(
        id=inv.id,
        org_id=inv.org_id,
        title=inv.title,
        description=inv.description,
        status=inv.status,
        severity=inv.severity,
        lead_analyst_id=inv.lead_analyst_id,
        lead_analyst_name=user.full_name if inv.lead_analyst_id == user.id else None,
        lead_analyst_email=user.email if inv.lead_analyst_id == user.id else None,
        member_count=len(initial_alerts_res),
        alerts=initial_alerts_res,
        notes=[],
        history=[
            InvestigationActionResponse(
                id=action.id,
                action_type=action.action_type,
                analyst_id=user.id,
                analyst_name=user.full_name,
                analyst_email=user.email,
                reason=action.reason,
                metadata=action.metadata_,
                created_at=action.created_at,
            )
        ],
        created_at=inv.created_at,
        updated_at=inv.updated_at,
    )


# ==============================================================================
# 3. GET SINGLE INVESTIGATION (FULL DETAIL)
# ==============================================================================

@router.get(
    "/{investigation_id}",
    response_model=InvestigationDetailResponse,
    summary="Get investigation details",
    description="Retrieves complete investigation details with associated alerts, notes, and audit history.",
)
async def get_investigation_endpoint(
    request: Request,
    investigation_id: uuid.UUID,
    user: User = Depends(require_role(["analyst", "lead_analyst", "admin"])),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> InvestigationDetailResponse:
    stmt = (
        select(AlertGroup)
        .options(selectinload(AlertGroup.lead_analyst))
        .where(AlertGroup.id == investigation_id, AlertGroup.org_id == org_id)
    )
    res = await session.execute(stmt)
    inv = res.scalar_one_or_none()
    if not inv:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Investigation not found in your organization.",
        )

    # 1. Fetch member alerts
    members_stmt = (
        select(GroupMember, Alert)
        .join(Alert, GroupMember.alert_id == Alert.id)
        .where(GroupMember.group_id == inv.id, Alert.org_id == org_id)
        .order_by(Alert.timestamp.desc())
    )
    members_res = await session.execute(members_stmt)
    alerts: List[InvestigationMemberAlertResponse] = []
    for member, alert in members_res.all():
        alerts.append(
            InvestigationMemberAlertResponse(
                id=alert.id,
                source_type=alert.source_type,
                source_identifier=alert.source_identifier,
                event_type=alert.event_type,
                source_severity=alert.source_severity,
                timestamp=alert.timestamp,
                hostname=alert.hostname,
                source_ip=alert.source_ip,
                destination_ip=alert.destination_ip,
                status=alert.status,
                added_at=member.added_at,
                added_by=member.added_by,
                reason=member.reason,
            )
        )

    # 2. Fetch notes
    notes_stmt = (
        select(InvestigationNote, User)
        .outerjoin(User, InvestigationNote.author_id == User.id)
        .where(InvestigationNote.investigation_id == inv.id, InvestigationNote.org_id == org_id)
        .order_by(InvestigationNote.created_at.asc())
    )
    notes_res = await session.execute(notes_stmt)
    notes: List[InvestigationNoteResponse] = []
    for note, author in notes_res.all():
        notes.append(
            InvestigationNoteResponse(
                id=note.id,
                investigation_id=note.investigation_id,
                author_id=note.author_id,
                author_name=author.full_name if author else None,
                author_email=author.email if author else None,
                note=note.note,
                created_at=note.created_at,
                updated_at=note.updated_at,
            )
        )

    # 3. Fetch action history
    actions_stmt = (
        select(AnalystAction, User)
        .outerjoin(User, AnalystAction.user_id == User.id)
        .where(
            AnalystAction.target_type == "ALERT_GROUP",
            AnalystAction.target_id == inv.id,
            AnalystAction.org_id == org_id,
        )
        .order_by(AnalystAction.created_at.asc())
    )
    actions_res = await session.execute(actions_stmt)
    history: List[InvestigationActionResponse] = []
    for action, author in actions_res.all():
        history.append(
            InvestigationActionResponse(
                id=action.id,
                action_type=action.action_type,
                analyst_id=action.user_id,
                analyst_name=author.full_name if author else None,
                analyst_email=author.email if author else None,
                reason=action.reason,
                metadata=action.metadata_,
                created_at=action.created_at,
            )
        )

    return InvestigationDetailResponse(
        id=inv.id,
        org_id=inv.org_id,
        title=inv.title,
        description=inv.description,
        status=inv.status,
        severity=inv.severity,
        lead_analyst_id=inv.lead_analyst_id,
        lead_analyst_name=inv.lead_analyst.full_name if inv.lead_analyst else None,
        lead_analyst_email=inv.lead_analyst.email if inv.lead_analyst else None,
        member_count=len(alerts),
        alerts=alerts,
        notes=notes,
        history=history,
        created_at=inv.created_at,
        updated_at=inv.updated_at,
    )


# ==============================================================================
# 4. UPDATE STATUS
# ==============================================================================

@router.patch(
    "/{investigation_id}/status",
    response_model=InvestigationSummaryResponse,
    summary="Change investigation status",
    description="Updates the status of an investigation and records an auditable action.",
)
async def update_investigation_status_endpoint(
    request: Request,
    investigation_id: uuid.UUID,
    payload: InvestigationStatusUpdateRequest,
    user: User = Depends(require_role(["lead_analyst", "admin"])),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> InvestigationSummaryResponse:
    client_ip = get_client_ip(request)

    stmt = select(AlertGroup).where(AlertGroup.id == investigation_id, AlertGroup.org_id == org_id)
    inv = (await session.execute(stmt)).scalar_one_or_none()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found in your organization.")

    old_status = inv.status
    new_status = payload.status.value

    if old_status == new_status:
        return InvestigationSummaryResponse.model_validate(inv)

    now = datetime.now(timezone.utc)
    inv.status = new_status
    inv.updated_at = now

    # Audit log
    audit = AuditLog(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        action="INVESTIGATION_STATUS_CHANGED",
        resource_type="INVESTIGATION",
        resource_id=str(inv.id),
        ip_address=client_ip,
        payload={
            "old_status": old_status,
            "new_status": new_status,
            "rationale": payload.rationale,
        },
    )
    session.add(audit)

    # Analyst action history
    action = AnalystAction(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        target_type="ALERT_GROUP",
        target_id=inv.id,
        action_type="STATUS_CHANGE",
        reason=payload.rationale or f"Status transitioned from {old_status} to {new_status}",
        metadata_={"old_status": old_status, "new_status": new_status},
        created_at=now,
    )
    session.add(action)

    await session.commit()
    await session.refresh(inv)

    # Member count
    cnt_res = await session.execute(
        select(func.count()).where(GroupMember.group_id == inv.id)
    )
    count = cnt_res.scalar() or 0

    return InvestigationSummaryResponse(
        id=inv.id,
        title=inv.title,
        description=inv.description,
        status=inv.status,
        severity=inv.severity,
        lead_analyst_id=inv.lead_analyst_id,
        member_count=count,
        created_at=inv.created_at,
        updated_at=inv.updated_at,
    )


# ==============================================================================
# 5. REASSIGN INVESTIGATION
# ==============================================================================

@router.patch(
    "/{investigation_id}/assign",
    response_model=InvestigationSummaryResponse,
    summary="Reassign investigation",
    description="Assigns or unassigns the lead analyst for an investigation.",
)
async def reassign_investigation_endpoint(
    request: Request,
    investigation_id: uuid.UUID,
    payload: InvestigationAssignRequest,
    user: User = Depends(require_role(["lead_analyst", "admin"])),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> InvestigationSummaryResponse:
    client_ip = get_client_ip(request)

    stmt = select(AlertGroup).where(AlertGroup.id == investigation_id, AlertGroup.org_id == org_id)
    inv = (await session.execute(stmt)).scalar_one_or_none()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found in your organization.")

    new_analyst_name = None
    if payload.lead_analyst_id:
        target_user = (
            await session.execute(
                select(User).where(User.id == payload.lead_analyst_id, User.org_id == org_id)
            )
        ).scalar_one_or_none()
        if not target_user:
            raise HTTPException(
                status_code=400, detail="Assigned user not found in your organization."
            )
        new_analyst_name = target_user.full_name

    old_analyst = str(inv.lead_analyst_id) if inv.lead_analyst_id else None
    new_analyst = str(payload.lead_analyst_id) if payload.lead_analyst_id else None

    now = datetime.now(timezone.utc)
    inv.lead_analyst_id = payload.lead_analyst_id
    inv.updated_at = now

    audit = AuditLog(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        action="INVESTIGATION_REASSIGNED",
        resource_type="INVESTIGATION",
        resource_id=str(inv.id),
        ip_address=client_ip,
        payload={
            "old_lead_analyst_id": old_analyst,
            "new_lead_analyst_id": new_analyst,
            "rationale": payload.rationale,
        },
    )
    session.add(audit)

    action = AnalystAction(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        target_type="ALERT_GROUP",
        target_id=inv.id,
        action_type="ASSIGN",
        reason=payload.rationale or f"Reassigned lead analyst to {new_analyst_name or 'None'}",
        metadata_={"old_lead_analyst_id": old_analyst, "new_lead_analyst_id": new_analyst},
        created_at=now,
    )
    session.add(action)

    await session.commit()
    await session.refresh(inv)

    cnt_res = await session.execute(
        select(func.count()).where(GroupMember.group_id == inv.id)
    )
    count = cnt_res.scalar() or 0

    return InvestigationSummaryResponse(
        id=inv.id,
        title=inv.title,
        description=inv.description,
        status=inv.status,
        severity=inv.severity,
        lead_analyst_id=inv.lead_analyst_id,
        lead_analyst_name=new_analyst_name,
        member_count=count,
        created_at=inv.created_at,
        updated_at=inv.updated_at,
    )


# ==============================================================================
# 6. ADD ALERTS TO INVESTIGATION
# ==============================================================================

@router.post(
    "/{investigation_id}/alerts",
    response_model=InvestigationDetailResponse,
    summary="Add alerts to investigation",
    description="Links existing tenant alerts to this investigation without mutating original alerts.",
)
async def add_alerts_to_investigation_endpoint(
    request: Request,
    investigation_id: uuid.UUID,
    payload: InvestigationAddAlertsRequest,
    user: User = Depends(require_role(["analyst", "lead_analyst", "admin"])),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> InvestigationDetailResponse:
    client_ip = get_client_ip(request)

    # 1. Verify investigation exists and belongs to tenant
    inv = (
        await session.execute(
            select(AlertGroup).where(AlertGroup.id == investigation_id, AlertGroup.org_id == org_id)
        )
    ).scalar_one_or_none()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found in your organization.")

    # 2. Verify all alert IDs strictly belong to the same tenant (prevent cross-tenant injection)
    alerts_stmt = select(Alert).where(Alert.id.in_(payload.alert_ids), Alert.org_id == org_id)
    verified_alerts = (await session.execute(alerts_stmt)).scalars().all()
    verified_id_map = {a.id: a for a in verified_alerts}

    if len(verified_id_map) != len(payload.alert_ids):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="One or more specified alerts do not exist or belong to another organization.",
        )

    # 3. Add to group_members (skip existing)
    now = datetime.now(timezone.utc)
    added_count = 0
    for aid in payload.alert_ids:
        existing = (
            await session.execute(
                select(GroupMember).where(
                    GroupMember.group_id == inv.id, GroupMember.alert_id == aid
                )
            )
        ).scalar_one_or_none()
        if not existing:
            member = GroupMember(
                group_id=inv.id,
                alert_id=aid,
                added_at=now,
                added_by=user.id,
                reason=payload.reason or "Analyst manual association",
            )
            session.add(member)
            added_count += 1

    inv.updated_at = now

    # Audit & Action history
    audit = AuditLog(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        action="INVESTIGATION_ALERT_ADDED",
        resource_type="INVESTIGATION",
        resource_id=str(inv.id),
        ip_address=client_ip,
        payload={
            "added_alert_ids": [str(aid) for aid in payload.alert_ids],
            "added_count": added_count,
            "reason": payload.reason,
        },
    )
    session.add(audit)

    action = AnalystAction(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        target_type="ALERT_GROUP",
        target_id=inv.id,
        action_type="ALERT_ADDED",
        reason=payload.reason or f"Linked {added_count} alert(s) to investigation",
        metadata_={"alert_ids": [str(aid) for aid in payload.alert_ids], "added_count": added_count},
        created_at=now,
    )
    session.add(action)

    await session.commit()

    return await get_investigation_endpoint(request, inv.id, user, org_id, session)


# ==============================================================================
# 7. REMOVE ALERT FROM INVESTIGATION
# ==============================================================================

@router.delete(
    "/{investigation_id}/alerts/{alert_id}",
    summary="Remove alert from investigation",
    description="Unlinks an alert from an investigation without modifying or deleting the original alert evidence.",
)
async def remove_alert_from_investigation_endpoint(
    request: Request,
    investigation_id: uuid.UUID,
    alert_id: uuid.UUID,
    reason: Optional[str] = Query(None, description="Reason for removing alert"),
    user: User = Depends(require_role(["lead_analyst", "admin"])),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
):
    client_ip = get_client_ip(request)

    # 1. Verify investigation belongs to tenant
    inv = (
        await session.execute(
            select(AlertGroup).where(AlertGroup.id == investigation_id, AlertGroup.org_id == org_id)
        )
    ).scalar_one_or_none()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found in your organization.")

    # 2. Check membership
    member = (
        await session.execute(
            select(GroupMember).where(
                GroupMember.group_id == inv.id, GroupMember.alert_id == alert_id
            )
        )
    ).scalar_one_or_none()
    if not member:
        raise HTTPException(
            status_code=404, detail="Alert is not linked to this investigation."
        )

    # Delete membership record ONLY (Alert entity is NOT touched)
    await session.delete(member)

    now = datetime.now(timezone.utc)
    inv.updated_at = now

    audit = AuditLog(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        action="INVESTIGATION_ALERT_REMOVED",
        resource_type="INVESTIGATION",
        resource_id=str(inv.id),
        ip_address=client_ip,
        payload={"removed_alert_id": str(alert_id), "reason": reason},
    )
    session.add(audit)

    action = AnalystAction(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        target_type="ALERT_GROUP",
        target_id=inv.id,
        action_type="ALERT_REMOVED",
        reason=reason or f"Unlinked alert {alert_id} from investigation",
        metadata_={"removed_alert_id": str(alert_id)},
        created_at=now,
    )
    session.add(action)

    await session.commit()
    return {"status": "success", "message": f"Alert {alert_id} unlinked from investigation."}


# ==============================================================================
# 8. ADD ANALYST NOTE
# ==============================================================================

@router.post(
    "/{investigation_id}/notes",
    response_model=InvestigationNoteResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Add note to investigation",
    description="Appends an analyst note to the investigation case timeline.",
)
async def add_investigation_note_endpoint(
    request: Request,
    investigation_id: uuid.UUID,
    payload: InvestigationAddNoteRequest,
    user: User = Depends(require_role(["analyst", "lead_analyst", "admin"])),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> InvestigationNoteResponse:
    client_ip = get_client_ip(request)

    inv = (
        await session.execute(
            select(AlertGroup).where(AlertGroup.id == investigation_id, AlertGroup.org_id == org_id)
        )
    ).scalar_one_or_none()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found in your organization.")

    now = datetime.now(timezone.utc)
    note = InvestigationNote(
        id=uuid.uuid4(),
        org_id=org_id,
        investigation_id=inv.id,
        author_id=user.id,
        note=payload.note.strip(),
        created_at=now,
        updated_at=now,
    )
    session.add(note)
    inv.updated_at = now

    audit = AuditLog(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        action="INVESTIGATION_NOTE_ADDED",
        resource_type="INVESTIGATION",
        resource_id=str(inv.id),
        ip_address=client_ip,
        payload={"note_id": str(note.id), "note_length": len(note.note)},
    )
    session.add(audit)

    action = AnalystAction(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        target_type="ALERT_GROUP",
        target_id=inv.id,
        action_type="COMMENT",
        reason="Analyst added note",
        metadata_={"note_id": str(note.id), "preview": note.note[:100]},
        created_at=now,
    )
    session.add(action)

    await session.commit()
    await session.refresh(note)

    return InvestigationNoteResponse(
        id=note.id,
        investigation_id=note.investigation_id,
        author_id=user.id,
        author_name=user.full_name,
        author_email=user.email,
        note=note.note,
        created_at=note.created_at,
        updated_at=note.updated_at,
    )


# ==============================================================================
# 9. MERGE INVESTIGATIONS
# ==============================================================================

@router.post(
    "/merge",
    response_model=InvestigationDetailResponse,
    summary="Merge investigations",
    description="Merges source investigation into target investigation, transferring alerts and marking source as MERGED.",
)
async def merge_investigations_endpoint(
    request: Request,
    payload: InvestigationMergeRequest,
    user: User = Depends(require_role(["lead_analyst", "admin"])),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> InvestigationDetailResponse:
    client_ip = get_client_ip(request)

    if payload.source_investigation_id == payload.target_investigation_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Source and target investigation cannot be the same.",
        )

    # Verify both investigations belong to the tenant
    source_inv = (
        await session.execute(
            select(AlertGroup).where(
                AlertGroup.id == payload.source_investigation_id, AlertGroup.org_id == org_id
            )
        )
    ).scalar_one_or_none()
    target_inv = (
        await session.execute(
            select(AlertGroup).where(
                AlertGroup.id == payload.target_investigation_id, AlertGroup.org_id == org_id
            )
        )
    ).scalar_one_or_none()

    if not source_inv or not target_inv:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="One or both investigations not found in your organization.",
        )

    # 1. Fetch source members
    source_members = (
        await session.execute(
            select(GroupMember).where(GroupMember.group_id == source_inv.id)
        )
    ).scalars().all()

    # 2. Fetch target members
    target_members = (
        await session.execute(
            select(GroupMember).where(GroupMember.group_id == target_inv.id)
        )
    ).scalars().all()
    target_alert_ids = {m.alert_id for m in target_members}

    now = datetime.now(timezone.utc)
    transferred_count = 0
    for sm in source_members:
        if sm.alert_id not in target_alert_ids:
            new_member = GroupMember(
                group_id=target_inv.id,
                alert_id=sm.alert_id,
                added_at=now,
                added_by=user.id,
                reason=f"Transferred via merge from {source_inv.id}: {payload.rationale}",
            )
            session.add(new_member)
            transferred_count += 1
        # Delete source membership
        await session.delete(sm)

    # 3. Mark source investigation as MERGED
    source_inv.status = "MERGED"
    source_inv.updated_at = now
    target_inv.updated_at = now

    # 4. Audit & Action logs
    audit = AuditLog(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        action="INVESTIGATION_MERGED",
        resource_type="INVESTIGATION",
        resource_id=str(target_inv.id),
        ip_address=client_ip,
        payload={
            "source_investigation_id": str(source_inv.id),
            "target_investigation_id": str(target_inv.id),
            "transferred_alerts_count": transferred_count,
            "rationale": payload.rationale,
        },
    )
    session.add(audit)

    action = AnalystAction(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        target_type="ALERT_GROUP",
        target_id=target_inv.id,
        action_type="MERGE",
        reason=payload.rationale,
        metadata_={
            "source_id": str(source_inv.id),
            "source_title": source_inv.title,
            "transferred_alerts": transferred_count,
        },
        created_at=now,
    )
    session.add(action)

    await session.commit()
    return await get_investigation_endpoint(request, target_inv.id, user, org_id, session)


# ==============================================================================
# 10. SPLIT INVESTIGATION
# ==============================================================================

@router.post(
    "/{investigation_id}/split",
    response_model=InvestigationDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Split investigation",
    description="Splits selected alerts from an existing investigation into a newly created investigation.",
)
async def split_investigation_endpoint(
    request: Request,
    investigation_id: uuid.UUID,
    payload: InvestigationSplitRequest,
    user: User = Depends(require_role(["lead_analyst", "admin"])),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> InvestigationDetailResponse:
    client_ip = get_client_ip(request)

    # 1. Verify source investigation
    source_inv = (
        await session.execute(
            select(AlertGroup).where(AlertGroup.id == investigation_id, AlertGroup.org_id == org_id)
        )
    ).scalar_one_or_none()
    if not source_inv:
        raise HTTPException(status_code=404, detail="Investigation not found in your organization.")

    # 2. Verify all alert_ids belong to the source investigation
    members_stmt = select(GroupMember).where(
        GroupMember.group_id == source_inv.id, GroupMember.alert_id.in_(payload.alert_ids)
    )
    source_members = (await session.execute(members_stmt)).scalars().all()
    if len(source_members) != len(payload.alert_ids):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="One or more specified alerts are not members of the source investigation.",
        )

    # 3. Create new investigation
    now = datetime.now(timezone.utc)
    new_inv = AlertGroup(
        id=uuid.uuid4(),
        org_id=org_id,
        title=payload.new_title.strip(),
        description=payload.description.strip() if payload.description else f"Split from {source_inv.title}",
        status="OPEN",
        severity=payload.severity.strip().upper() if payload.severity else source_inv.severity,
        lead_analyst_id=user.id,
        created_at=now,
        updated_at=now,
    )
    session.add(new_inv)
    await session.flush()

    # 4. Transfer memberships
    for sm in source_members:
        await session.delete(sm)
        new_member = GroupMember(
            group_id=new_inv.id,
            alert_id=sm.alert_id,
            added_at=now,
            added_by=user.id,
            reason=f"Split from investigation {source_inv.id}: {payload.rationale}",
        )
        session.add(new_member)

    source_inv.updated_at = now

    # 5. Audit & Action history
    audit = AuditLog(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        action="INVESTIGATION_SPLIT",
        resource_type="INVESTIGATION",
        resource_id=str(new_inv.id),
        ip_address=client_ip,
        payload={
            "source_investigation_id": str(source_inv.id),
            "new_investigation_id": str(new_inv.id),
            "split_alerts_count": len(payload.alert_ids),
            "rationale": payload.rationale,
        },
    )
    session.add(audit)

    action = AnalystAction(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        target_type="ALERT_GROUP",
        target_id=new_inv.id,
        action_type="SPLIT",
        reason=payload.rationale,
        metadata_={
            "source_id": str(source_inv.id),
            "split_alerts_count": len(payload.alert_ids),
        },
        created_at=now,
    )
    session.add(action)

    await session.commit()
    return await get_investigation_endpoint(request, new_inv.id, user, org_id, session)

