import uuid
from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, ConfigDict


class InvestigationSummary(BaseModel):
    """Investigation group summary for overview dashboard."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    status: str
    severity: str
    member_count: int
    created_at: datetime
    updated_at: datetime


class OverviewResponse(BaseModel):
    """Overview dashboard core metrics."""

    total_alerts_received: int
    investigation_groups_count: int
    alerts_requiring_review: int
    recent_investigations: List[InvestigationSummary]


class HealthResponse(BaseModel):
    """Health check status response."""

    status: str
    version: str
    database: str
    redis: str
    timestamp: datetime

