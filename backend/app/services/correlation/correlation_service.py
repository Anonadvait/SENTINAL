import uuid
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.alert import Alert
from app.models.correlation import CorrelationResult
from app.services.correlation.deterministic_matcher import (
    CorrelationCandidateMatch,
    DeterministicMatcher,
)


class CorrelationService:
    """
    Manages deterministic correlation evaluation and candidate retrieval for alerts.
    Enforces strict multi-tenant isolation via org_id.
    """

    def __init__(self, matcher: Optional[DeterministicMatcher] = None):
        self.matcher = matcher or DeterministicMatcher()

    async def evaluate_alert_correlations(
        self,
        session: AsyncSession,
        org_id: uuid.UUID,
        alert_id: uuid.UUID,
        force_reevaluate: bool = False,
    ) -> Tuple[Alert, List[CorrelationResult]]:
        """
        Evaluates deterministic correlation rules for a specific alert against all other
        alerts belonging to the same tenant organization.

        Returns:
            (source_alert, list_of_saved_correlation_results)
        """
        # 1. Fetch source alert within tenant
        source_stmt = select(Alert).where(Alert.id == alert_id, Alert.org_id == org_id)
        source_res = await session.execute(source_stmt)
        source_alert = source_res.scalar_one_or_none()

        if not source_alert:
            return None, []

        # 2. If force_reevaluate, clear existing candidate correlations for this alert
        if force_reevaluate:
            del_stmt = delete(CorrelationResult).where(
                CorrelationResult.org_id == org_id,
                CorrelationResult.alert_id == alert_id,
            )
            await session.execute(del_stmt)

        # 3. Fetch candidate alerts in the same tenant (excluding self)
        # We order by timestamp DESC to evaluate recent alerts first
        cand_stmt = (
            select(Alert)
            .where(Alert.org_id == org_id, Alert.id != alert_id)
            .order_by(Alert.timestamp.desc())
            .limit(500)
        )
        cand_res = await session.execute(cand_stmt)
        candidate_alerts = cand_res.scalars().all()

        saved_results: List[CorrelationResult] = []

        # 4. Evaluate each candidate alert
        for cand in candidate_alerts:
            matches: List[CorrelationCandidateMatch] = self.matcher.evaluate_alert_pair(
                source_alert=source_alert,
                candidate_alert=cand,
            )

            for m in matches:
                # Check if correlation pair already exists for this rule
                check_stmt = select(CorrelationResult).where(
                    CorrelationResult.org_id == org_id,
                    CorrelationResult.alert_id == alert_id,
                    CorrelationResult.correlated_alert_id == cand.id,
                    CorrelationResult.rule_name == m.rule_name,
                )
                existing_res = await session.execute(check_stmt)
                existing = existing_res.scalar_one_or_none()

                if existing:
                    # Update existing record
                    existing.score = m.score
                    existing.details = m.to_details_dict()
                    existing.status = m.status
                    saved_results.append(existing)
                else:
                    new_corr = CorrelationResult(
                        org_id=org_id,
                        alert_id=alert_id,
                        correlated_alert_id=cand.id,
                        rule_name=m.rule_name,
                        score=m.score,
                        status=m.status,
                        details=m.to_details_dict(),
                    )
                    session.add(new_corr)
                    saved_results.append(new_corr)

        await session.commit()

        # Eagerly load saved results to populate relationships and avoid lazy-load errors
        loaded_results = await self.get_alert_correlations(session, org_id, alert_id)
        return source_alert, loaded_results

    async def get_alert_correlations(
        self,
        session: AsyncSession,
        org_id: uuid.UUID,
        alert_id: uuid.UUID,
    ) -> List[CorrelationResult]:
        """
        Retrieves all correlation candidates identified for an alert within the organization.
        Eagerly loads the correlated candidate alert.
        """
        stmt = (
            select(CorrelationResult)
            .where(
                CorrelationResult.org_id == org_id,
                CorrelationResult.alert_id == alert_id,
            )
            .options(selectinload(CorrelationResult.correlated_alert))
            .order_by(CorrelationResult.score.desc(), CorrelationResult.created_at.desc())
        )
        result = await session.execute(stmt)
        return list(result.scalars().all())

    async def get_correlation_detail(
        self,
        session: AsyncSession,
        org_id: uuid.UUID,
        correlation_id: uuid.UUID,
    ) -> Optional[CorrelationResult]:
        """
        Retrieves a single correlation result with both source and candidate alerts loaded.
        """
        stmt = (
            select(CorrelationResult)
            .where(
                CorrelationResult.id == correlation_id,
                CorrelationResult.org_id == org_id,
            )
            .options(
                selectinload(CorrelationResult.alert),
                selectinload(CorrelationResult.correlated_alert),
            )
        )
        result = await session.execute(stmt)
        return result.scalar_one_or_none()
