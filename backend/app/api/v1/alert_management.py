from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.database.dependencies import get_db

from backend.app.models.alert_activity import AlertActivity

from backend.app.schemas.alert_activity import (
    AlertActionRequest,
    AlertActivityResponse,
)

from backend.app.services.detection.alert_management import (
    manage_alert,
)


router = APIRouter(
    prefix="/detection/alerts",
    tags=["Alert Investigation"],
)


@router.post(
    "/{alert_id}/actions",
    response_model=AlertActivityResponse,
)
def perform_alert_action(
    alert_id: int,
    payload: AlertActionRequest,
    db: Session = Depends(get_db),
):
    """
    Acknowledge, resolve or classify a detection alert.
    """

    try:

        activity = manage_alert(
            db=db,
            alert_id=alert_id,
            action=payload.action,
            analyst_identifier=payload.analyst_identifier,
            note=payload.note,
        )

        return activity

    except LookupError as exc:

        raise HTTPException(
            status_code=404,
            detail=str(exc),
        )

    except ValueError as exc:

        raise HTTPException(
            status_code=409,
            detail=str(exc),
        )


@router.get(
    "/{alert_id}/history",
    response_model=list[AlertActivityResponse],
)
def get_alert_history(
    alert_id: int,
    db: Session = Depends(get_db),
):
    """
    Retrieve the investigation history of a detection alert.
    """

    from backend.app.models.detection_alert import DetectionAlert

    alert = db.get(
        DetectionAlert,
        alert_id,
    )

    if alert is None:

        raise HTTPException(
            status_code=404,
            detail="Detection alert not found.",
        )

    statement = (
        select(AlertActivity)
        .where(AlertActivity.alert_id == alert_id)
        .order_by(
            AlertActivity.created_at.asc(),
            AlertActivity.id.asc(),
        )
    )

    return db.scalars(statement).all()