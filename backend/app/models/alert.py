import uuid
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import ForeignKey, String, DateTime, Index
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.dialects.postgresql import UUID as PG_UUID, JSONB
from sqlalchemy import JSON

from app.database import Base


class Alert(Base):
    """
    Alert entity representing a raw and normalized cybersecurity event.

    CRITICAL INVARIANTS:
    1. raw_alert is immutable and preserves the exact verbatim data received.
    2. status must NEVER be automatically set to harmless or dismissed.
    3. Multi-tenant isolation is strictly maintained via org_id.
    """

    __tablename__ = "alerts"

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    org_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    batch_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("csv_imports.id", ondelete="SET NULL"),
        nullable=True,
    )
    source_type: Mapped[str] = mapped_column(
        String(50), nullable=False
    )  # SIEM_ALERT, EDR_ALERT, FIREWALL_ALERT, MANUAL_UPLOAD, EMAIL_REQUEST
    source_identifier: Mapped[str] = mapped_column(String(255), nullable=False)
    event_type: Mapped[str] = mapped_column(String(100), nullable=False)
    source_severity: Mapped[str] = mapped_column(
        String(50), nullable=False
    )  # LOW, MEDIUM, HIGH, CRITICAL, UNKNOWN
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )  # Generation time at source
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )  # Ingestion time at Sentinel
    source_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    destination_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    username: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    # JSON structures
    device_info: Mapped[dict] = mapped_column(
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        default=dict,
    )
    user_info: Mapped[dict] = mapped_column(
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        default=dict,
    )

    # Core data preservation
    raw_alert: Mapped[dict] = mapped_column(
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
    )  # Verbatim source payload, never overwritten
    normalized_data: Mapped[dict] = mapped_column(
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
    )  # Universal normalized representation

    dedup_fingerprint: Mapped[str] = mapped_column(
        String(64), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(
        String(50),
        default="PENDING_REVIEW",
        nullable=False,
    )  # PENDING_REVIEW, IN_REVIEW, ESCALATED, CLOSED

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    # Relationships
    organization = relationship("Organization", back_populates="alerts")
    group_memberships = relationship(
        "GroupMember", back_populates="alert", cascade="all, delete-orphan"
    )

    __table_args__ = (
        Index("idx_alerts_org_source_ident", "org_id", "source_type", "source_identifier"),
        Index("idx_alerts_org_timestamp", "org_id", "timestamp"),
        Index("idx_alerts_org_status", "org_id", "status"),
        Index("idx_alerts_org_severity", "org_id", "source_severity"),
    )

