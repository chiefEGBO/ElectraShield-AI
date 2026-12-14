from datetime import timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.audit.logger import (
    GENESIS_HASH,
    calculate_record_hash,
)
from backend.app.models.audit_log import AuditLog


def normalize_timestamp(timestamp):
    """
    Normalize timestamps to UTC for consistent hash verification.
    SQLite may return naive timestamps, while PostgreSQL returns
    timezone-aware timestamps.
    """
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=timezone.utc)

    return timestamp.astimezone(timezone.utc)


def verify_audit_chain(db: Session) -> dict:
    """
    Verify the integrity of the complete audit hash chain.

    Checks:
    - Genesis hash of the first record.
    - Previous-hash linkage between consecutive records.
    - Recalculated SHA-256 hash against each stored record hash.
    """

    records = db.scalars(
        select(AuditLog).order_by(AuditLog.id.asc())
    ).all()

    total_records = len(records)

    if not records:
        return {
            "valid": True,
            "total_records": 0,
            "verified_records": 0,
            "first_invalid_record_id": None,
            "error": None,
            "message": "Audit chain is empty. No integrity issues detected.",
        }

    expected_previous_hash = GENESIS_HASH
    verified_records = 0

    for record in records:

        # Verify the previous-hash link.
        if record.previous_hash != expected_previous_hash:
            return {
                "valid": False,
                "total_records": total_records,
                "verified_records": verified_records,
                "first_invalid_record_id": record.id,
                "error": "Previous hash mismatch.",
                "message": (
                    f"Audit chain integrity failure at record {record.id}."
                ),
            }

        # Recalculate the record hash.
        recalculated_hash = calculate_record_hash(
            event_type=record.event_type,
            entity_type=record.entity_type,
            entity_id=record.entity_id,
            actor=record.actor,
            details=record.details,
            previous_hash=record.previous_hash,
            created_at=normalize_timestamp(record.created_at),
        )

        # Compare calculated hash with stored hash.
        if recalculated_hash != record.record_hash:
            return {
                "valid": False,
                "total_records": total_records,
                "verified_records": verified_records,
                "first_invalid_record_id": record.id,
                "error": "Record hash mismatch.",
                "message": (
                    f"Audit record {record.id} has been modified "
                    "or its stored hash is invalid."
                ),
            }

        expected_previous_hash = record.record_hash
        verified_records += 1

    return {
        "valid": True,
        "total_records": total_records,
        "verified_records": verified_records,
        "first_invalid_record_id": None,
        "error": None,
        "message": "Audit chain integrity verified successfully.",
    }