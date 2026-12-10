import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class InvestigationStatus(str, Enum):
    OPEN = "OPEN"
    IN_INVESTIGATION = "IN_INVESTIGATION"
    ESCALATED = "ESCALATED"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"
    MERGED = "MERGED"


class InvestigationSeverity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


# --- Request Schemas ---

class InvestigationCreateRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=255, description="Investigation title")
    description: Optional[str] = Field(None, description="Detailed context or scope")
    severity: str = Field("MEDIUM", description="LOW, MEDIUM, HIGH, CRITICAL")
    lead_analyst_id: Optional[uuid.UUID] = Field(None, description="Assigned lead analyst ID")
    alert_ids: Optional[List[uuid.UUID]] = Field(default_factory=list, description="Initial alerts to attach")


class InvestigationUpdateRequest(BaseModel):
    title: Optional[str] = Field(None, min_length=1, max_length=255)
    description: Optional[str] = None
    severity: Optional[str] = None
    lead_analyst_id: Optional[uuid.UUID] = None


class InvestigationStatusUpdateRequest(BaseModel):
    status: InvestigationStatus = Field(..., description="Updated investigation status")
    rationale: Optional[str] = Field(None, description="Analyst reason for status change")


class InvestigationAssignRequest(BaseModel):
    lead_analyst_id: Optional[uuid.UUID] = Field(None, description="Analyst user ID or null to unassign")
    rationale: Optional[str] = Field(None, description="Analyst reason for reassignment")


class InvestigationAddAlertsRequest(BaseModel):
    alert_ids: List[uuid.UUID] = Field(..., min_length=1, description="List of alert IDs to link")
    reason: Optional[str] = Field(None, description="Analyst justification for correlation")


class InvestigationAddNoteRequest(BaseModel):
    note: str = Field(..., min_length=1, max_length=10000, description="Analyst note or journal entry")


class InvestigationMergeRequest(BaseModel):
    source_investigation_id: uuid.UUID = Field(..., description="Investigation to be merged and closed")
    target_investigation_id: uuid.UUID = Field(..., description="Target investigation that receives alerts")
    rationale: str = Field(..., min_length=1, description="Justification for merging incidents")


class InvestigationSplitRequest(BaseModel):
    new_title: str = Field(..., min_length=1, max_length=255, description="Title of new split investigation")
    alert_ids: List[uuid.UUID] = Field(..., min_length=1, description="Alert IDs to transfer to new investigation")
    rationale: str = Field(..., min_length=1, description="Justification for splitting incident")
    description: Optional[str] = None
    severity: Optional[str] = "MEDIUM"


# --- Response Schemas ---

class InvestigationNoteResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    investigation_id: uuid.UUID
    author_id: Optional[uuid.UUID] = None
    author_name: Optional[str] = None
    author_email: Optional[str] = None
    note: str
    created_at: datetime
    updated_at: datetime


class InvestigationMemberAlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source_type: str
    source_identifier: str
    event_type: str
    source_severity: str
    timestamp: datetime
    hostname: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    status: str
    added_at: datetime
    added_by: Optional[uuid.UUID] = None
    reason: Optional[str] = None


class InvestigationActionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    action_type: str
    analyst_id: Optional[uuid.UUID] = None
    analyst_name: Optional[str] = None
    analyst_email: Optional[str] = None
    reason: str
    metadata: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class InvestigationSummaryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    description: Optional[str] = None
    status: str
    severity: str
    lead_analyst_id: Optional[uuid.UUID] = None
    lead_analyst_name: Optional[str] = None
    member_count: int = 0
    created_at: datetime
    updated_at: datetime


class InvestigationDetailResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    org_id: uuid.UUID
    title: str
    description: Optional[str] = None
    status: str
    severity: str
    lead_analyst_id: Optional[uuid.UUID] = None
    lead_analyst_name: Optional[str] = None
    lead_analyst_email: Optional[str] = None
    member_count: int = 0
    alerts: List[InvestigationMemberAlertResponse] = Field(default_factory=list)
    notes: List[InvestigationNoteResponse] = Field(default_factory=list)
    history: List[InvestigationActionResponse] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


class InvestigationListResponse(BaseModel):
    items: List[InvestigationSummaryResponse]
    total: int
    limit: int
    offset: int

