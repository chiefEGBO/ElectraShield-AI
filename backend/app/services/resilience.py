from datetime import datetime

from sqlalchemy.orm import Session

from backend.app.models.response_action import ResponseAction

from backend.app.services.response_actions import (
    create_response_action,
    InvalidResponseActionError,
)


def activate_backup_endpoint(
    db: Session,
    incident_id: int,
    primary_endpoint: str,
    backup_endpoint: str,
    created_by: str,
    expires_at: datetime,
) -> ResponseAction:

    """Initiate backup endpoint activation for an affected service."""

    if not primary_endpoint or not primary_endpoint.strip():
        raise InvalidResponseActionError(
            "Primary endpoint is required."
        )

    if not backup_endpoint or not backup_endpoint.strip():
        raise InvalidResponseActionError(
            "Backup endpoint is required."
        )

    if primary_endpoint.strip() == backup_endpoint.strip():
        raise InvalidResponseActionError(
            "Primary and backup endpoints must be different."
        )

    return create_response_action(
        db=db,
        incident_id=incident_id,
        action_type="activate_backup_endpoint",
        target_type="service_endpoint",
        target_identifier=backup_endpoint.strip(),
        reason=(
            "BACKUP ENDPOINT ACTIVATION INITIATED. "
            f"Primary endpoint: {primary_endpoint.strip()}. "
            f"Backup endpoint: {backup_endpoint.strip()}."
        ),
        created_by=created_by,
        expires_at=expires_at,
    )


def activate_connection_throttling(
    db: Session,
    incident_id: int,
    service_endpoint: str,
    max_requests_per_minute: int,
    created_by: str,
    expires_at: datetime,
) -> ResponseAction:

    """Initiate connection throttling for an overloaded service."""

    if not service_endpoint or not service_endpoint.strip():
        raise InvalidResponseActionError(
            "Service endpoint is required."
        )

    if (
        isinstance(max_requests_per_minute, bool)
        or not isinstance(max_requests_per_minute, int)
        or max_requests_per_minute <= 0
    ):
        raise InvalidResponseActionError(
            "Maximum requests per minute must be a positive integer."
        )

    return create_response_action(
        db=db,
        incident_id=incident_id,
        action_type="throttle_connections",
        target_type="service_endpoint",
        target_identifier=service_endpoint.strip(),
        reason=(
            "CONNECTION THROTTLING INITIATED. "
            f"Maximum permitted request rate: "
            f"{max_requests_per_minute} requests per minute."
        ),
        created_by=created_by,
        expires_at=expires_at,
    )