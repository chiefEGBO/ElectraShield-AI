from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.app.database.dependencies import get_db

from backend.app.schemas.incident_activity import (
    IncidentActivityCreateRequest,
    IncidentActivityResponse,
)

from backend.app.services.incidents.activity import (
    IncidentNotFoundError,
    InvalidIncidentActionError,
    manage_incident_activity,
    get_incident_history,
)


router = APIRouter(
    prefix="/incidents",
    tags=["Incident Investigation"],
)


@router.post(
    "/{incident_id}/actions",
    response_model=IncidentActivityResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_incident_action(
    incident_id: int,
    payload: IncidentActivityCreateRequest,
    db: Session = Depends(get_db),
):

    try:
        return manage_incident_activity(
            db=db,
            incident_id=incident_id,
            action=payload.action,
            analyst_identifier=payload.analyst_identifier,
            new_status=payload.new_status,
            assigned_to=payload.assigned_to,
            note=payload.note,
        )

    except IncidentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )

    except InvalidIncidentActionError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )


@router.get(
    "/{incident_id}/history",
    response_model=list[IncidentActivityResponse],
)
def get_incident_activity_history(
    incident_id: int,
    db: Session = Depends(get_db),
):

    try:
        return get_incident_history(
            db=db,
            incident_id=incident_id,
        )

    except IncidentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )