from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.database.dependencies import get_db

from backend.app.models.detection_alert import DetectionAlert

from backend.app.schemas.detection_alert import (
    DetectionAlertResponse,
    AlertSeverity,
    AlertStatus,
)

from backend.app.services.detection.service import (
    process_security_event,
)


router = APIRouter(
    prefix="/detection",
    tags=["Security Detection"],
)


@router.post(
    "/process/{event_id}",
    response_model=list[DetectionAlertResponse],
)
def process_event(
    event_id: int,
    db: Session = Depends(get_db),
):
    """
    Evaluate a security event and persist detection alerts.
    """

    try:

        alerts = process_security_event(
            db=db,
            event_id=event_id,
        )

        return alerts

    except LookupError as exc:

        raise HTTPException(
            status_code=404,
            detail=str(exc),
        )


@router.get(
    "/alerts",
    response_model=list[DetectionAlertResponse],
)
def list_detection_alerts(
    severity: Optional[AlertSeverity] = None,
    status: Optional[AlertStatus] = None,
    rule_id: Optional[str] = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """
    Retrieve detection alerts with optional filters.
    """

    statement = select(DetectionAlert)

    if severity:

        statement = statement.where(
            DetectionAlert.severity == severity
        )

    if status:

        statement = statement.where(
            DetectionAlert.status == status
        )

    if rule_id:

        statement = statement.where(
            DetectionAlert.rule_id == rule_id
        )

    statement = (
        statement
        .order_by(DetectionAlert.detected_at.desc())
        .offset(skip)
        .limit(limit)
    )

    return db.scalars(statement).all()


@router.get(
    "/alerts/{alert_id}",
    response_model=DetectionAlertResponse,
)
def get_detection_alert(
    alert_id: int,
    db: Session = Depends(get_db),
):
    """
    Retrieve a specific detection alert.
    """

    alert = db.get(
        DetectionAlert,
        alert_id,
    )

    if alert is None:

        raise HTTPException(
            status_code=404,
            detail="Detection alert not found.",
        )

    return alert