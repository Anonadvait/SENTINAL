import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.common import AlertStatus, Severity, SourceType


class AlertIngestRequest(BaseModel):
    """
    Schema for ingesting raw alerts into Sentinel.
    Validates essential fields while accepting arbitrary source-specific fields.
    """

    model_config = ConfigDict(extra="allow")

    source_type: SourceType = Field(
        ...,
        description="Ingestion source type: SIEM_ALERT, EDR_ALERT, FIREWALL_ALERT, MANUAL_UPLOAD, EMAIL_REQUEST",
    )
    source_identifier: str = Field(
        ..., min_length=1, max_length=255, description="Unique identifier at the source"
    )
    event_type: str = Field(
        ..., min_length=1, max_length=100, description="Normalized or raw event type"
    )
    source_severity: str = Field(
        ..., min_length=1, max_length=50, description="Severity supplied by source"
    )
    timestamp: datetime = Field(
        ..., description="UTC timestamp of when the event occurred at source"
    )
    source_ip: Optional[str] = Field(None, max_length=45)
    destination_ip: Optional[str] = Field(None, max_length=45)
    hostname: Optional[str] = Field(None, max_length=255)
    username: Optional[str] = Field(None, max_length=255)
    device_info: Optional[Dict[str, Any]] = Field(default_factory=dict)
    user_info: Optional[Dict[str, Any]] = Field(default_factory=dict)
    raw_details: Optional[Dict[str, Any]] = Field(default_factory=dict)

    @field_validator("source_identifier", "event_type", "source_severity")
    @classmethod
    def strip_non_empty(cls, v: str) -> str:
        s = v.strip()
        if not s:
            raise ValueError("Field must not be empty or whitespace only.")
        return s


class NormalizedAlertSchema(BaseModel):
    """Universal normalized schema representation of a security event."""

    version: str = "1.0"
    source_type: SourceType
    source_identifier: str
    event_type: str
    normalized_severity: Severity
    source_severity: str
    event_timestamp: str
    ingested_at: str
    network: Dict[str, Optional[str]]
    host: Dict[str, Any]
    user: Dict[str, Any]
    additional_attributes: Dict[str, Any]


class AlertResponse(BaseModel):
    """Full detail of an ingested alert."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    org_id: uuid.UUID
    source_type: SourceType
    source_identifier: str
    event_type: str
    source_severity: str
    timestamp: datetime
    ingested_at: datetime
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    hostname: Optional[str] = None
    username: Optional[str] = None
    device_info: Dict[str, Any]
    user_info: Dict[str, Any]
    raw_alert: Dict[str, Any]
    normalized_data: Dict[str, Any]
    dedup_fingerprint: str
    status: AlertStatus
    created_at: datetime
    updated_at: datetime


class AlertListResponse(BaseModel):
    """Paginated list of alerts."""

    items: List[AlertResponse]
    total: int
    limit: int
    offset: int


class CSVImportSummary(BaseModel):
    """Result summary of a bulk CSV ingestion."""

    total_rows: int
    ingested: int
    duplicates: int
    errors: List[Dict[str, Any]]
    batch_id: Optional[uuid.UUID] = None

