import ipaddress

from datetime import datetime, timezone, timedelta

from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.audit.logger import record_audit_event
from backend.app.models.incident import Incident
from backend.app.models.incident_activity import IncidentActivity
from backend.app.models.response_action import ResponseAction


class IncidentNotFoundError(Exception):
    pass


class ResponseActionNotFoundError(Exception):
    pass


class InvalidResponseActionError(Exception):
    pass


class TrustedTargetError(Exception):
    pass


ALLOWED_ACTIONS = {
    "block_source_ip": {"source_ip"},
    "restrict_account": {"account"},
    "terminate_session": {"session"},
    "rate_limit_api": {"api_endpoint"},
    "reject_device": {"bvas_device"},
    "suspend_access": {"account", "service"},
    "flag_results_for_review": {"result_submission"},
    "activate_offline_queue": {"upload_service"},
    "activate_backup_endpoint": {"service_endpoint"},
    "throttle_connections": {"service_endpoint"},
}

MAX_ACTION_DURATION = timedelta(hours=24)

def _normalize_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)



def get_trusted_source_ips() -> list:
    configured = settings.TRUSTED_SOURCE_IPS

    return [
        item.strip()
        for item in configured.split(",")
        if item.strip()
    ]


def is_trusted_ip(target_ip: str) -> bool:

    try:
        address = ipaddress.ip_address(target_ip)
    except ValueError:
        raise InvalidResponseActionError(
            "A valid IP address is required."
        )

    for trusted_entry in get_trusted_source_ips():

        try:
            network = ipaddress.ip_network(
                trusted_entry,
                strict=False,
            )

            if address in network:
                return True

        except ValueError:
            continue

    return False


def record_response_activity(
    db: Session,
    incident_id: int,
    analyst_identifier: str,
    note: str,
) -> None:

    activity = IncidentActivity(
        incident_id=incident_id,
        action="note_added",
        analyst_identifier=analyst_identifier,
        note=note,
    )

    db.add(activity)


def create_response_action(
    db: Session,
    incident_id: int,
    action_type: str,
    target_type: str,
    target_identifier: str,
    reason: str,
    created_by: str,
    expires_at: datetime,
) -> ResponseAction:

    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id)
        .first()
    )

    if incident is None:
        raise IncidentNotFoundError(
            f"Incident {incident_id} was not found."
        )

    if str(incident.status or "").strip().lower() in {"resolved", "false_positive"}:
        raise InvalidResponseActionError(
            "Response actions cannot be initiated "
            "for resolved or false-positive incidents."
        )

    if action_type not in ALLOWED_ACTIONS:
        raise InvalidResponseActionError(
            f"Unsupported response action: {action_type}."
        )

    if target_type not in ALLOWED_ACTIONS[action_type]:
        raise InvalidResponseActionError(
            f"Invalid target type for {action_type}."
        )

    if not target_identifier or not target_identifier.strip():
        raise InvalidResponseActionError(
            "A target identifier is required."
        )

    if not reason or not reason.strip():
        raise InvalidResponseActionError(
            "A reason is required."
        )

    if not created_by or not created_by.strip():
        raise InvalidResponseActionError(
            "An analyst identifier is required."
        )

    if expires_at.tzinfo is None:
        raise InvalidResponseActionError(
            "Expiration time must include a timezone."
        )

    now = datetime.now(timezone.utc)

    if expires_at <= now:
        raise InvalidResponseActionError(
            "Expiration time must be in the future."
        )

    if expires_at > now + MAX_ACTION_DURATION:
        raise InvalidResponseActionError(
            "Response actions cannot exceed 24 hours."
        )

    target_identifier = target_identifier.strip()
    created_by = created_by.strip()
    reason = reason.strip()

    if action_type == "block_source_ip":

        if is_trusted_ip(target_identifier):
            raise TrustedTargetError(
                "This IP address belongs to the trusted allowlist."
            )

    response_action = ResponseAction(
        incident_id=incident_id,
        action_type=action_type,
        target_type=target_type,
        target_identifier=target_identifier,
        reason=reason,
        status="active",
        simulation_only=True,
        created_by=created_by,
        expires_at=expires_at,
    )

    try:
        db.add(response_action)
        db.flush()

        record_response_activity(
            db,
            incident_id,
            created_by,
            (
    f"RESPONSE ACTION CREATED: "
    f"Action ID {response_action.id}, "
    f"type {action_type}, "
    f"target {target_identifier}. "
    f"Reason: {reason}."
),
        )

        record_audit_event(
            db,
            event_type="RESPONSE_ACTION_CREATED",
            entity_type="response_action",
            entity_id=str(response_action.id),
            actor=created_by,
            details={
                "incident_id": incident_id,
                "action_type": action_type,
                "target_type": target_type,
                "target_identifier": target_identifier,
                "reason": reason,
                "status": "active",
                "expires_at": expires_at.isoformat(),
            },
        )

        db.commit()
        db.refresh(response_action)

    except Exception:
        db.rollback()
        raise

    return response_action


def override_response_action(
    db: Session,
    action_id: int,
    overridden_by: str,
    override_reason: str,
) -> ResponseAction:

    action = (
        db.query(ResponseAction)
        .filter(ResponseAction.id == action_id)
        .with_for_update()
        .first()
    )

    if action is None:
        raise ResponseActionNotFoundError(
            f"Response action {action_id} was not found."
        )

    if action.status != "active":
        raise InvalidResponseActionError(
            "Only active response actions can be overridden."
        )

    if _normalize_utc(action.expires_at) <= datetime.now(timezone.utc):
        raise InvalidResponseActionError(
            "This response action has expired."
        )

    if not overridden_by or not overridden_by.strip():
        raise InvalidResponseActionError(
            "An analyst identifier is required."
        )

    if not override_reason or not override_reason.strip():
        raise InvalidResponseActionError(
            "An override reason is required."
        )

    overridden_by = overridden_by.strip()
    override_reason = override_reason.strip()

    action.status = "overridden"
    action.overridden_by = overridden_by
    action.override_reason = override_reason
    action.overridden_at = datetime.now(timezone.utc)

    try:
        record_response_activity(
            db,
            action.incident_id,
            overridden_by,
            (
                f"RESPONSE ACTION OVERRIDDEN: "
                f"Action ID {action.id}, "
                f"type {action.action_type}, "
                f"target {action.target_identifier}. "
                f"Reason: {override_reason}."
            ),
        )

        record_audit_event(
            db,
            event_type="RESPONSE_ACTION_OVERRIDDEN",
            entity_type="response_action",
            entity_id=str(action.id),
            actor=overridden_by,
            details={
                "incident_id": action.incident_id,
                "action_type": action.action_type,
                "target_type": action.target_type,
                "target_identifier": action.target_identifier,
                "previous_status": "active",
                "new_status": "overridden",
                "override_reason": override_reason,
                "overridden_at": action.overridden_at.isoformat(),
            },
        )

        db.commit()
        db.refresh(action)

    except Exception:
        db.rollback()
        raise

    return action


def expire_response_actions(
    db: Session,
) -> int:

    now = datetime.now(timezone.utc)

    expired_actions = (
        db.query(ResponseAction)
        .filter(
            ResponseAction.status == "active",
            ResponseAction.expires_at <= now,
        )
        .with_for_update()
        .all()
    )

    try:
        for action in expired_actions:

            action.status = "expired"

            record_response_activity(
                db,
                action.incident_id,
                "system",
                (
                    f"RESPONSE ACTION EXPIRED: "
                    f"Action ID {action.id}, "
                    f"type {action.action_type}, "
                    f"target {action.target_identifier}."
                ),
            )

            record_audit_event(
                db,
                event_type="RESPONSE_ACTION_EXPIRED",
                entity_type="response_action",
                entity_id=str(action.id),
                actor="system",
                details={
                    "incident_id": action.incident_id,
                    "action_type": action.action_type,
                    "target_type": action.target_type,
                    "target_identifier": action.target_identifier,
                    "previous_status": "active",
                    "new_status": "expired",
                    "expires_at": action.expires_at.isoformat(),
                },
            )

        db.commit()

    except Exception:
        db.rollback()
        raise

    return len(expired_actions)


def list_response_actions(
    db: Session,
    incident_id: int | None = None,
) -> list[ResponseAction]:

    expire_response_actions(db)

    query = db.query(ResponseAction)

    if incident_id is not None:
        query = query.filter(
            ResponseAction.incident_id == incident_id
        )

    return (
        query
        .order_by(ResponseAction.created_at.desc())
        .all()
    )