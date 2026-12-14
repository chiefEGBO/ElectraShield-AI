from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from backend.app.database.dependencies import get_db

from backend.app.schemas.incident import (
    IncidentCreateRequest,
    IncidentResponse,
)

from backend.app.services.incidents.service import (
    AlertNotFoundError,
    IncidentAlreadyExistsError,
    IncidentNotFoundError,
    create_incident_from_alert,
    get_incident,
    list_incidents,
)


router = APIRouter(
    prefix="/incidents",
    tags=["Incident Management"],
)


@router.post(
    "/from-alert/{alert_id}",
    response_model=IncidentResponse,
    status_code=status.HTTP_201_CREATED,
)
def escalate_alert(
    alert_id: int,
    payload: IncidentCreateRequest,
    db: Session = Depends(get_db),
):

    try:
        return create_incident_from_alert(
            db=db,
            alert_id=alert_id,
            assigned_to=payload.assigned_to,
        )

    except AlertNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )

    except IncidentAlreadyExistsError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        )


@router.get(
    "/",
    response_model=list[IncidentResponse],
)
def get_incidents(
    incident_status: Literal[
        "open",
        "investigating",
        "mitigated",
        "resolved",
        "false_positive",
    ] | None = Query(default=None, alias="status"),

    severity: Literal[
        "low",
        "medium",
        "high",
        "critical",
    ] | None = None,

    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),

    db: Session = Depends(get_db),
):

    return list_incidents(
        db=db,
        status=incident_status,
        severity=severity,
        skip=skip,
        limit=limit,
    )


@router.get(
    "/{incident_id}",
    response_model=IncidentResponse,
)
def get_incident_by_id(
    incident_id: int,
    db: Session = Depends(get_db),
):

    try:
        return get_incident(
            db=db,
            incident_id=incident_id,
        )

    except IncidentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )