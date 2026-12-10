import uuid
from typing import List, Optional
from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    get_client_ip,
    get_current_user,
    get_verified_org_id,
    require_role,
)
from app.core.exceptions import ResourceNotFoundException
from app.database import get_db
from app.models.alert import Alert
from app.models.audit_log import AuditLog
from app.models.user import User
from app.schemas.correlation import (
    CorrelatedAlertSummary,
    CorrelationCandidateResponse,
    CorrelationDetailResponse,
    CorrelationDetailsSchema,
    CorrelationEvaluationRequest,
    CorrelationEvaluationResponse,
)
from app.services.correlation.correlation_service import CorrelationService

router = APIRouter(tags=["Correlation"])
correlation_service = CorrelationService()


def _format_candidate_response(cr) -> CorrelationCandidateResponse:
    alert_summary = None
    if cr.correlated_alert:
        alert_summary = CorrelatedAlertSummary(
            id=cr.correlated_alert.id,
            source_type=cr.correlated_alert.source_type,
            source_identifier=cr.correlated_alert.source_identifier,
            event_type=cr.correlated_alert.event_type,
            source_severity=cr.correlated_alert.source_severity,
            timestamp=cr.correlated_alert.timestamp,
            hostname=cr.correlated_alert.hostname,
            username=cr.correlated_alert.username,
            source_ip=cr.correlated_alert.source_ip,
            destination_ip=cr.correlated_alert.destination_ip,
        )

    return CorrelationCandidateResponse(
        id=cr.id,
        org_id=cr.org_id,
        alert_id=cr.alert_id,
        correlated_alert_id=cr.correlated_alert_id,
        rule_name=cr.rule_name,
        status=cr.status,
        score=float(cr.score) if cr.score is not None else None,
        details=CorrelationDetailsSchema(**(cr.details or {})),
        correlated_alert=alert_summary,
        created_at=cr.created_at,
    )


@router.post(
    "/alerts/{alert_id}/correlate",
    response_model=CorrelationEvaluationResponse,
    summary="Evaluate deterministic alert correlations",
    description=(
        "Executes deterministic entity matching rules against alerts in the same tenant. "
        "Produces correlation candidates with explainable supporting and contradictory evidence. "
        "Does NOT automatically group, modify investigations, or dismiss alerts."
    ),
)
async def evaluate_alert_correlations_endpoint(
    request: Request,
    alert_id: uuid.UUID,
    payload: Optional[CorrelationEvaluationRequest] = Body(default_factory=CorrelationEvaluationRequest),
    user: User = Depends(require_role(["analyst", "lead_analyst", "admin"])),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> CorrelationEvaluationResponse:
    client_ip = get_client_ip(request)
    force = payload.force_reevaluate if payload else False

    source_alert, results = await correlation_service.evaluate_alert_correlations(
        session=session,
        org_id=org_id,
        alert_id=alert_id,
        force_reevaluate=force,
    )

    if not source_alert:
        raise ResourceNotFoundException("Alert", str(alert_id))

    # Format candidates
    candidate_responses = [_format_candidate_response(cr) for cr in results]
    rules_triggered = list({cr.rule_name for cr in results})

    # Record transparent audit log
    audit = AuditLog(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        action="ALERT_CORRELATION_EVALUATED",
        resource_type="ALERT",
        resource_id=str(alert_id),
        payload={
            "total_candidates_found": len(candidate_responses),
            "rules_triggered": rules_triggered,
            "force_reevaluate": force,
            "analyst_email": user.email,
        },
        ip_address=client_ip,
    )
    session.add(audit)
    await session.commit()

    return CorrelationEvaluationResponse(
        evaluated_alert_id=alert_id,
        total_candidates_found=len(candidate_responses),
        rules_triggered=rules_triggered,
        candidates=candidate_responses,
    )


@router.get(
    "/alerts/{alert_id}/correlations",
    response_model=List[CorrelationCandidateResponse],
    summary="List correlation candidates for an alert",
    description="Retrieves all candidate correlations and transparent evidence for an alert.",
)
async def get_alert_correlations_endpoint(
    request: Request,
    alert_id: uuid.UUID,
    user: User = Depends(require_role(["analyst", "lead_analyst", "admin"])),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> List[CorrelationCandidateResponse]:
    client_ip = get_client_ip(request)

    # Verify source alert exists in tenant
    alert_stmt = select(Alert).where(Alert.id == alert_id, Alert.org_id == org_id)
    alert_res = await session.execute(alert_stmt)
    source_alert = alert_res.scalar_one_or_none()
    if not source_alert:
        raise ResourceNotFoundException("Alert", str(alert_id))

    results = await correlation_service.get_alert_correlations(
        session=session,
        org_id=org_id,
        alert_id=alert_id,
    )

    candidate_responses = [_format_candidate_response(cr) for cr in results]

    # Audit access
    audit = AuditLog(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        action="ALERT_CORRELATIONS_ACCESSED",
        resource_type="ALERT",
        resource_id=str(alert_id),
        payload={
            "candidates_returned": len(candidate_responses),
            "analyst_email": user.email,
        },
        ip_address=client_ip,
    )
    session.add(audit)
    await session.commit()

    return candidate_responses


@router.get(
    "/correlations/{correlation_id}",
    response_model=CorrelationDetailResponse,
    summary="Get single correlation candidate detail",
    description="Retrieves granular technical evidence and contradiction signals for a correlation link.",
)
async def get_correlation_detail_endpoint(
    request: Request,
    correlation_id: uuid.UUID,
    user: User = Depends(require_role(["analyst", "lead_analyst", "admin"])),
    org_id: uuid.UUID = Depends(get_verified_org_id),
    session: AsyncSession = Depends(get_db),
) -> CorrelationDetailResponse:
    client_ip = get_client_ip(request)

    cr = await correlation_service.get_correlation_detail(
        session=session,
        org_id=org_id,
        correlation_id=correlation_id,
    )

    if not cr:
        raise ResourceNotFoundException("CorrelationResult", str(correlation_id))

    src_summary = None
    if cr.alert:
        src_summary = CorrelatedAlertSummary(
            id=cr.alert.id,
            source_type=cr.alert.source_type,
            source_identifier=cr.alert.source_identifier,
            event_type=cr.alert.event_type,
            source_severity=cr.alert.source_severity,
            timestamp=cr.alert.timestamp,
            hostname=cr.alert.hostname,
            username=cr.alert.username,
            source_ip=cr.alert.source_ip,
            destination_ip=cr.alert.destination_ip,
        )

    cand_summary = None
    if cr.correlated_alert:
        cand_summary = CorrelatedAlertSummary(
            id=cr.correlated_alert.id,
            source_type=cr.correlated_alert.source_type,
            source_identifier=cr.correlated_alert.source_identifier,
            event_type=cr.correlated_alert.event_type,
            source_severity=cr.correlated_alert.source_severity,
            timestamp=cr.correlated_alert.timestamp,
            hostname=cr.correlated_alert.hostname,
            username=cr.correlated_alert.username,
            source_ip=cr.correlated_alert.source_ip,
            destination_ip=cr.correlated_alert.destination_ip,
        )

    # Audit access
    audit = AuditLog(
        id=uuid.uuid4(),
        org_id=org_id,
        user_id=user.id,
        action="CORRELATION_DETAIL_ACCESSED",
        resource_type="CORRELATION_RESULT",
        resource_id=str(correlation_id),
        payload={"analyst_email": user.email, "rule_name": cr.rule_name},
        ip_address=client_ip,
    )
    session.add(audit)
    await session.commit()

    return CorrelationDetailResponse(
        id=cr.id,
        org_id=cr.org_id,
        alert_id=cr.alert_id,
        correlated_alert_id=cr.correlated_alert_id,
        rule_name=cr.rule_name,
        status=cr.status,
        score=float(cr.score) if cr.score is not None else None,
        details=CorrelationDetailsSchema(**(cr.details or {})),
        alert=src_summary,
        correlated_alert=cand_summary,
        created_at=cr.created_at,
    )
