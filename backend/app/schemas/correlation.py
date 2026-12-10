import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class CorrelationDetailsSchema(BaseModel):
    """Structured explainability details for a deterministic correlation."""

    matched_entity_type: str = Field(..., description="Type of entity matched (e.g., HOSTNAME, IP, FILE_HASH)")
    matched_entity_value: str = Field(..., description="Normalized value of the matched entity")
    source_field: str = Field(..., description="Source alert field path where entity was extracted")
    candidate_field: str = Field(..., description="Candidate alert field path where entity was extracted")
    supporting_evidence: List[Dict[str, Any]] = Field(default_factory=list, description="Structured supporting evidence items")
    contradictory_evidence: List[Dict[str, Any]] = Field(default_factory=list, description="Contradictory or conflict signals identified")


class CorrelatedAlertSummary(BaseModel):
    """Concise summary of an alert involved in a correlation."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source_type: str
    source_identifier: str
    event_type: str
    source_severity: str
    timestamp: datetime
    hostname: Optional[str] = None
    username: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None


class CorrelationCandidateResponse(BaseModel):
    """Correlation candidate link with full explainability metadata."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    org_id: uuid.UUID
    alert_id: uuid.UUID
    correlated_alert_id: uuid.UUID
    rule_name: str
    status: str = "CANDIDATE"
    score: Optional[float] = None
    details: CorrelationDetailsSchema
    correlated_alert: Optional[CorrelatedAlertSummary] = None
    created_at: datetime


class CorrelationEvaluationRequest(BaseModel):
    """Request options for evaluating deterministic correlations."""

    force_reevaluate: bool = Field(
        default=False,
        description="Whether to clear and re-evaluate existing candidate correlations for this alert",
    )


class CorrelationEvaluationResponse(BaseModel):
    """Response returned upon running deterministic correlation evaluation on an alert."""

    evaluated_alert_id: uuid.UUID
    total_candidates_found: int
    rules_triggered: List[str]
    candidates: List[CorrelationCandidateResponse]


class CorrelationDetailResponse(BaseModel):
    """Detailed view of a specific correlation link between two alerts."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    org_id: uuid.UUID
    alert_id: uuid.UUID
    correlated_alert_id: uuid.UUID
    rule_name: str
    status: str
    score: Optional[float] = None
    details: CorrelationDetailsSchema
    alert: Optional[CorrelatedAlertSummary] = None
    correlated_alert: Optional[CorrelatedAlertSummary] = None
    created_at: datetime

