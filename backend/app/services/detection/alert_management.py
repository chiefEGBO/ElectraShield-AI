from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.models.detection_alert import DetectionAlert
from backend.app.models.alert_activity import AlertActivity


ALLOWED_TRANSITIONS = {
    "open": {
        "acknowledged": "acknowledged",
    },
    "acknowledged": {
        "resolved": "resolved",
        "false_positive": "false_positive",
    },
}


def manage_alert(
    db: Session,
    alert_id: int,
    action: str,
    analyst_identifier: str,
    note: str,
) -> AlertActivity:
    """
    Apply an allowed investigation action to a detection alert.

    The alert update and investigation-history record are
    committed together.
    """

    try:

        alert = db.scalar(
            select(DetectionAlert)
            .where(DetectionAlert.id == alert_id)
            .with_for_update()
        )

        if alert is None:
            raise LookupError(
                f"Detection alert with ID {alert_id} was not found."
            )

        previous_status = alert.status

        allowed_actions = ALLOWED_TRANSITIONS.get(
            previous_status,
            {},
        )

        new_status = allowed_actions.get(action)

        if new_status is None:

            raise ValueError(
                f"Action '{action}' is not permitted "
                f"for an alert with status '{previous_status}'."
            )

        activity = AlertActivity(
            alert_id=alert.id,
            action=action,
            previous_status=previous_status,
            new_status=new_status,
            analyst_identifier=analyst_identifier,
            note=note,
        )

        alert.status = new_status

        db.add(activity)

        db.commit()

        db.refresh(activity)

        return activity

    except Exception:

        db.rollback()
        raise