import uuid
from typing import List
from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, get_verified_org_id
from app.database import get_db
from app.models.alert import Alert
from app.models.alert_group import AlertGroup
from app.models.group_member import GroupMember
from app.models.user import User
from app.schemas.overview import InvestigationSummary, OverviewResponse

router = APIRouter(tags=["Overview"])


@router.get(
    "/overview",
    response_model=OverviewResponse,
    summary="Get Overview Metrics",
    description="Calculates core metrics: total alerts, investigation groups, alerts requiring review, and recent investigations.",
)
async def get_overview_metrics(
    user: User = Depends(get_current_user),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> OverviewResponse:
    # 1. Total alerts received
    total_alerts_query = select(func.count(Alert.id)).where(Alert.org_id == org_id)
    total_alerts_res = await session.execute(total_alerts_query)
    total_alerts = total_alerts_res.scalar() or 0

    # 2. Number of investigation groups
    total_groups_query = select(func.count(AlertGroup.id)).where(AlertGroup.org_id == org_id)
    total_groups_res = await session.execute(total_groups_query)
    total_groups = total_groups_res.scalar() or 0

    # 3. Alerts requiring review (status == 'PENDING_REVIEW')
    review_alerts_query = select(func.count(Alert.id)).where(
        Alert.org_id == org_id,
        Alert.status == "PENDING_REVIEW",
    )
    review_alerts_res = await session.execute(review_alerts_query)
    alerts_requiring_review = review_alerts_res.scalar() or 0

    # 4. Recent investigations
    groups_query = (
        select(AlertGroup)
        .where(AlertGroup.org_id == org_id)
        .order_by(AlertGroup.updated_at.desc())
        .limit(5)
    )
    groups_res = await session.execute(groups_query)
    recent_groups = groups_res.scalars().all()

    investigation_summaries: List[InvestigationSummary] = []
    for g in recent_groups:
        count_members_query = select(func.count(GroupMember.alert_id)).where(
            GroupMember.group_id == g.id
        )
        members_res = await session.execute(count_members_query)
        m_count = members_res.scalar() or 0

        investigation_summaries.append(
            InvestigationSummary(
                id=g.id,
                title=g.title,
                status=g.status,
                severity=g.severity,
                member_count=m_count,
                created_at=g.created_at,
                updated_at=g.updated_at,
            )
        )

    return OverviewResponse(
        total_alerts_received=total_alerts,
        investigation_groups_count=total_groups,
        alerts_requiring_review=alerts_requiring_review,
        recent_investigations=investigation_summaries,
    )


@router.get(
    "/investigations",
    response_model=List[InvestigationSummary],
    summary="List investigations",
    description="Lists all investigation groups for the organization.",
)
async def list_investigations(
    user: User = Depends(get_current_user),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> List[InvestigationSummary]:
    groups_query = (
        select(AlertGroup)
        .where(AlertGroup.org_id == org_id)
        .order_by(AlertGroup.created_at.desc())
    )
    groups_res = await session.execute(groups_query)
    groups = groups_res.scalars().all()

    results: List[InvestigationSummary] = []
    for g in groups:
        count_members_query = select(func.count(GroupMember.alert_id)).where(
            GroupMember.group_id == g.id
        )
        members_res = await session.execute(count_members_query)
        m_count = members_res.scalar() or 0

        results.append(
            InvestigationSummary(
                id=g.id,
                title=g.title,
                status=g.status,
                severity=g.severity,
                member_count=m_count,
                created_at=g.created_at,
                updated_at=g.updated_at,
            )
        )

    return results
