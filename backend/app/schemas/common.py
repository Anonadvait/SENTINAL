from enum import Enum


class SourceType(str, Enum):
    """Permitted alert ingestion source types."""

    SIEM_ALERT = "SIEM_ALERT"
    EDR_ALERT = "EDR_ALERT"
    FIREWALL_ALERT = "FIREWALL_ALERT"
    MANUAL_UPLOAD = "MANUAL_UPLOAD"
    EMAIL_REQUEST = "EMAIL_REQUEST"


class Severity(str, Enum):
    """Standard severity classifications."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"


class AlertStatus(str, Enum):
    """
    Alert lifecycle states.
    CRITICAL INVARIANT: Alerts must NEVER be automatically classified as harmless or dismissed.
    """

    PENDING_REVIEW = "PENDING_REVIEW"
    IN_REVIEW = "IN_REVIEW"
    ESCALATED = "ESCALATED"
    CONTAINED = "CONTAINED"
    CLOSED = "CLOSED"


class GroupStatus(str, Enum):
    """Investigation group lifecycle states."""

    OPEN = "OPEN"
    IN_INVESTIGATION = "IN_INVESTIGATION"
    ESCALATED = "ESCALATED"
    CLOSED = "CLOSED"

