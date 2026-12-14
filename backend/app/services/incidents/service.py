from uuid import uuid4

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.models.detection_alert import DetectionAlert
from backend.app.models.incident import Incident


class IncidentNotFoundError(Exception):
    pass


class AlertNotFoundError(Exception):
    pass


class IncidentAlreadyExistsError(Exception):
    pass


def generate_incident_code() -> str:
    return f"INC-{uuid4().hex[:12].upper()}"


def create_incident_from_alert(
    db: Session,
    alert_id: int,
    assigned_to: str | None = None,
) -> Incident:

    alert = (
        db.query(DetectionAlert)
        .filter(DetectionAlert.id == alert_id)
        .first()
    )

    if alert is None:
        raise AlertNotFoundError(
            f"Detection alert {alert_id} was not found."
        )

    existing_incident = (
        db.query(Incident)
        .filter(Incident.alert_id == alert_id)
        .first()
    )

    if existing_incident is not None:
        raise IncidentAlreadyExistsError(
            f"Alert {alert_id} has already been escalated."
        )

    incident = Incident(
        incident_code=generate_incident_code(),
        alert_id=alert.id,
        title=alert.title,
        description=alert.description,
        severity=alert.severity,
        status="open",
        assigned_to=assigned_to,
    )

    try:
        db.add(incident)
        db.commit()
        db.refresh(incident)

    except IntegrityError:
        db.rollback()

        existing_incident = (
            db.query(Incident)
            .filter(Incident.alert_id == alert_id)
            .first()
        )

        if existing_incident is not None:
            raise IncidentAlreadyExistsError(
                f"Alert {alert_id} has already been escalated."
            )

        raise

    return incident


def get_incident(
    db: Session,
    incident_id: int,
) -> Incident:

    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id)
        .first()
    )

    if incident is None:
        raise IncidentNotFoundError(
            f"Incident {incident_id} was not found."
        )

    return incident


def list_incidents(
    db: Session,
    status: str | None = None,
    severity: str | None = None,
    skip: int = 0,
    limit: int = 100,
) -> list[Incident]:

    query = db.query(Incident)

    if status:
        query = query.filter(Incident.status == status)

    if severity:
        query = query.filter(Incident.severity == severity)

    return (
        query
        .order_by(Incident.created_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )