from sqlalchemy.orm import Session

from backend.app.models.incident import Incident
from backend.app.models.incident_activity import IncidentActivity
from backend.app.audit.logger import record_audit_event


class IncidentNotFoundError(Exception):
    pass


class InvalidIncidentActionError(Exception):
    pass


ALLOWED_STATUS_TRANSITIONS = {
    "open": ["investigating", "false_positive"],
    "investigating": ["mitigated", "resolved", "false_positive"],
    "mitigated": ["investigating", "resolved"],
    "resolved": [],
    "false_positive": [],
}


def manage_incident_activity(
    db: Session,
    incident_id: int,
    action: str,
    analyst_identifier: str,
    new_status: str | None = None,
    assigned_to: str | None = None,
    note: str | None = None,
) -> IncidentActivity:

    if not analyst_identifier or not analyst_identifier.strip():
        raise InvalidIncidentActionError(
            "An analyst identifier is required."
        )

    analyst_identifier = analyst_identifier.strip()

    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id)
        .first()
    )

    if incident is None:
        raise IncidentNotFoundError(
            f"Incident {incident_id} was not found."
        )

    previous_status = incident.status

    if action == "status_changed":

        if not new_status:
            raise InvalidIncidentActionError(
                "A new status is required for a status change."
            )

        allowed_statuses = ALLOWED_STATUS_TRANSITIONS.get(
            previous_status,
            [],
        )

        if new_status not in allowed_statuses:
            raise InvalidIncidentActionError(
                f"Cannot change incident status from "
                f"'{previous_status}' to '{new_status}'."
            )

        incident.status = new_status

    elif action == "assigned":

        if not assigned_to or not assigned_to.strip():
            raise InvalidIncidentActionError(
                "A valid analyst assignment is required."
            )

        assigned_to = assigned_to.strip()
        incident.assigned_to = assigned_to

    elif action == "note_added":

        if not note or not note.strip():
            raise InvalidIncidentActionError(
                "An investigation note is required."
            )

        note = note.strip()

    else:
        raise InvalidIncidentActionError(
            f"Unsupported incident action: {action}."
        )

    activity = IncidentActivity(
        incident_id=incident.id,
        action=action,
        previous_status=(
            previous_status if action == "status_changed" else None
        ),
        new_status=(
            new_status if action == "status_changed" else None
        ),
        analyst_identifier=analyst_identifier,
        assigned_to=(
            assigned_to if action == "assigned" else None
        ),
        note=note if note else None,
    )

    audit_details = {
        "action": action,
        "incident_id": incident.id,
        "previous_status": previous_status,
    }

    if action == "status_changed":
        audit_details["new_status"] = new_status

    elif action == "assigned":
        audit_details["assigned_to"] = assigned_to

    elif action == "note_added":
        audit_details["note"] = note

    event_type = {
        "status_changed": "INCIDENT_STATUS_CHANGED",
        "assigned": "INCIDENT_ASSIGNED",
        "note_added": "INCIDENT_NOTE_ADDED",
    }[action]

    try:
        db.add(activity)

        record_audit_event(
            db=db,
            event_type=event_type,
            entity_type="incident",
            entity_id=incident.id,
            actor=analyst_identifier,
            details=audit_details,
        )

        # Both the incident activity and audit record are
        # committed within the same database transaction.
        db.commit()
        db.refresh(activity)

    except Exception:
        db.rollback()
        raise

    return activity


def get_incident_history(
    db: Session,
    incident_id: int,
) -> list[IncidentActivity]:

    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id)
        .first()
    )

    if incident is None:
        raise IncidentNotFoundError(
            f"Incident {incident_id} was not found."
        )

    return (
        db.query(IncidentActivity)
        .filter(IncidentActivity.incident_id == incident_id)
        .order_by(IncidentActivity.created_at.asc())
        .all()
    )