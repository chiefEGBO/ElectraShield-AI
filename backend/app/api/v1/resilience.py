from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.app.database.dependencies import get_db
from backend.app.schemas.resilience import (
    BackupEndpointRequest,
    ConnectionThrottlingRequest,
)
from backend.app.schemas.response_action import ResponseActionResponse
from backend.app.services.resilience import (
    activate_backup_endpoint,
    activate_connection_throttling,
)
from backend.app.services.response_actions import (
    IncidentNotFoundError,
    InvalidResponseActionError,
)


router = APIRouter(
    prefix="/resilience",
    tags=["Resilience Operations"],
)


@router.post(
    "/backup-endpoint",
    response_model=ResponseActionResponse,
    status_code=status.HTTP_201_CREATED,
)
def simulate_backup_endpoint_activation(
    request: BackupEndpointRequest,
    db: Session = Depends(get_db),
):
    try:
        action = activate_backup_endpoint(
            db=db,
            incident_id=request.incident_id,
            primary_endpoint=request.primary_endpoint,
            backup_endpoint=request.backup_endpoint,
            created_by=request.created_by,
            expires_at=request.expires_at,
        )

        return action

    except IncidentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc

    except InvalidResponseActionError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@router.post(
    "/throttle-connections",
    response_model=ResponseActionResponse,
    status_code=status.HTTP_201_CREATED,
)
def simulate_connection_throttling(
    request: ConnectionThrottlingRequest,
    db: Session = Depends(get_db),
):
    try:
        action = activate_connection_throttling(
            db=db,
            incident_id=request.incident_id,
            service_endpoint=request.service_endpoint,
            max_requests_per_minute=request.max_requests_per_minute,
            created_by=request.created_by,
            expires_at=request.expires_at,
        )

        return action

    except IncidentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc

    except InvalidResponseActionError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc