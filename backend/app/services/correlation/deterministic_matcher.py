import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from app.models.alert import Alert
from app.services.correlation.contradiction_handler import ContradictionHandler
from app.services.correlation.correlation_rules import (
    ALL_CORRELATION_RULES,
    BaseCorrelationRule,
    RuleEvaluationResult,
)
from app.services.correlation.entity_extractor import AlertEntities, EntityExtractor


@dataclass
class CorrelationCandidateMatch:
    """Represents a validated correlation match between a source alert and candidate alert."""

    org_id: uuid.UUID
    alert_id: uuid.UUID
    correlated_alert_id: uuid.UUID
    rule_name: str
    score: float
    status: str  # CANDIDATE
    matched_entity_type: str
    matched_entity_value: str
    source_field: str
    candidate_field: str
    supporting_evidence: List[Dict[str, Any]]
    contradictory_evidence: List[Dict[str, Any]]

    def to_details_dict(self) -> Dict[str, Any]:
        """Formats the JSONB details payload stored in correlation_results."""
        return {
            "matched_entity_type": self.matched_entity_type,
            "matched_entity_value": self.matched_entity_value,
            "source_field": self.source_field,
            "candidate_field": self.candidate_field,
            "supporting_evidence": self.supporting_evidence,
            "contradictory_evidence": self.contradictory_evidence,
        }


class DeterministicMatcher:
    """
    Coordinates entity extraction, deterministic rule evaluation, noise filtering,
    and contradiction analysis between alert pairs.
    """

    def __init__(self, rules: Optional[List[BaseCorrelationRule]] = None):
        self.rules = rules or ALL_CORRELATION_RULES

    def evaluate_alert_pair(
        self,
        source_alert: Alert,
        candidate_alert: Alert,
    ) -> List[CorrelationCandidateMatch]:
        """
        Evaluates a source alert against a candidate alert across all rules.
        Returns a list of candidate matches (if any).
        """
        # Ensure alerts are distinct
        if source_alert.id == candidate_alert.id:
            return []

        # Extract normalized entities with provenance
        source_entities = EntityExtractor.extract_from_alert(source_alert)
        candidate_entities = EntityExtractor.extract_from_alert(candidate_alert)

        # Analyze potential contradictions / conflict signals
        source_os = (source_alert.device_info or {}).get("os") or (source_alert.device_info or {}).get("platform")
        candidate_os = (candidate_alert.device_info or {}).get("os") or (candidate_alert.device_info or {}).get("platform")

        contradictions = ContradictionHandler.analyze_contradictions(
            source_entities=source_entities,
            candidate_entities=candidate_entities,
            source_time=source_alert.timestamp,
            candidate_time=candidate_alert.timestamp,
            source_os=source_os,
            candidate_os=candidate_os,
        )

        # Check for disqualifying contradictions
        # If the ONLY overlap is public infrastructure, do not emit any candidate matches
        for c in contradictions:
            if c.get("conflict_type") == "PUBLIC_INFRASTRUCTURE_ONLY":
                return []

        matches: List[CorrelationCandidateMatch] = []

        # Evaluate deterministic rules
        for rule in self.rules:
            result: Optional[RuleEvaluationResult] = rule.evaluate(source_entities, candidate_entities)
            if result and result.matched:
                # Apply score discount if contradictions exist
                final_score = result.score
                if contradictions:
                    # Penalize by 0.15 for each significant contradiction, min score 0.20
                    penalty = 0.15 * len(contradictions)
                    final_score = max(0.20, round(final_score - penalty, 4))
                else:
                    final_score = round(final_score, 4)

                matches.append(
                    CorrelationCandidateMatch(
                        org_id=source_alert.org_id,
                        alert_id=source_alert.id,
                        correlated_alert_id=candidate_alert.id,
                        rule_name=result.rule_name,
                        score=final_score,
                        status="CANDIDATE",
                        matched_entity_type=result.matched_entity_type,
                        matched_entity_value=result.matched_entity_value,
                        source_field=result.source_field,
                        candidate_field=result.candidate_field,
                        supporting_evidence=result.supporting_evidence,
                        contradictory_evidence=contradictions,
                    )
                )

        return matches

