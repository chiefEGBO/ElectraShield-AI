import hashlib
import json
from datetime import datetime, timezone

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from backend.app.models.audit_log import AuditLog

GENESIS_HASH = "0" * 64
AUDIT_LOCK_ID = 748291


def canonicalize_details(details: dict) -> str:
    return json.dumps(
        details,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )


def calculate_record_hash(
    event_type: str,
    entity_type: str,
    entity_id: str,
    actor: str,
    details: dict,
    previous_hash: str,
    created_at: datetime,
) -> str:

    payload = {
        "event_type": event_type,
        "entity_type": entity_type,
        "entity_id": str(entity_id),
        "actor": actor,
        "details": canonicalize_details(details),
        "previous_hash": previous_hash,
        "created_at": created_at.astimezone(
            timezone.utc
        ).isoformat(),
    }

    serialized = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )

    return hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()


def record_audit_event(
    db: Session,
    event_type: str,
    entity_type: str,
    entity_id: str | int,
    actor: str,
    details: dict | None = None,
) -> AuditLog:

    if not event_type.strip():
        raise ValueError("Event type is required.")

    if not entity_type.strip():
        raise ValueError("Entity type is required.")

    if not actor.strip():
        raise ValueError("Actor is required.")

    details = details or {}

    try:
        if db.bind.dialect.name == "postgresql":
            db.execute(
                text("SELECT pg_advisory_xact_lock(:lock_id)"),
                {"lock_id": AUDIT_LOCK_ID},
            )

        previous_record = db.scalar(
            select(AuditLog)
            .order_by(AuditLog.id.desc())
            .limit(1)
        )

        previous_hash = (
            previous_record.record_hash
            if previous_record
            else GENESIS_HASH
        )

        created_at = datetime.now(timezone.utc)

        record_hash = calculate_record_hash(
            event_type=event_type,
            entity_type=entity_type,
            entity_id=str(entity_id),
            actor=actor,
            details=details,
            previous_hash=previous_hash,
            created_at=created_at,
        )

        audit_record = AuditLog(
            event_type=event_type,
            entity_type=entity_type,
            entity_id=str(entity_id),
            actor=actor,
            details=details,
            previous_hash=previous_hash,
            record_hash=record_hash,
            created_at=created_at,
        )

        db.add(audit_record)
        db.flush()

        return audit_record

    except Exception:
        db.rollback()
        raise