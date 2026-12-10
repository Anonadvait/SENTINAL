from typing import Any, Dict, Optional


class SentinelException(Exception):
    """Base exception for Sentinel application."""

    def __init__(
        self,
        message: str,
        error_code: str = "INTERNAL_ERROR",
        status_code: int = 500,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message)
        self.message = message
        self.error_code = error_code
        self.status_code = status_code
        self.details = details or {}


class DuplicateAlertException(SentinelException):
    """Raised when an alert with identical source attributes or fingerprint already exists."""

    def __init__(
        self,
        message: str,
        source_type: str,
        source_identifier: str,
        existing_alert_id: Optional[str] = None,
    ):
        super().__init__(
            message=message,
            error_code="DUPLICATE_ALERT",
            status_code=409,
            details={
                "source_type": source_type,
                "source_identifier": source_identifier,
                "existing_alert_id": existing_alert_id,
            },
        )


class AlertValidationException(SentinelException):
    """Raised when an alert payload fails schema or business rules validation."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(
            message=message,
            error_code="ALERT_VALIDATION_ERROR",
            status_code=422,
            details=details or {},
        )


class ResourceNotFoundException(SentinelException):
    """Raised when an entity is not found within tenant boundary."""

    def __init__(self, resource_type: str, resource_id: Any):
        rid_str = str(resource_id)
        super().__init__(
            message=f"{resource_type} with ID '{rid_str}' was not found.",
            error_code="RESOURCE_NOT_FOUND",
            status_code=404,
            details={"resource_type": resource_type, "resource_id": rid_str},
        )


class TenantIsolationException(SentinelException):
    """Raised when cross-tenant access violation is detected."""

    def __init__(self, message: str = "Access denied across tenant boundary."):
        super().__init__(
            message=message,
            error_code="TENANT_ISOLATION_VIOLATION",
            status_code=403,
        )

