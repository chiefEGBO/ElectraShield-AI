import pytest

from backend.app.database.connection import SessionLocal
from backend.app.models.audit_log import AuditLog
from backend.app.audit.logger import record_audit_event
from backend.app.audit.verification import verify_audit_chain


@pytest.fixture
def db():
    session = SessionLocal()

    # Keep audit tests isolated from previous test runs.
    session.query(AuditLog).delete()
    session.commit()

    yield session

    session.rollback()
    session.query(AuditLog).delete()
    session.commit()
    session.close()


def create_audit_record(db, event_type, entity_id):
    record = record_audit_event(
        db=db,
        event_type=event_type,
        entity_type="security_event",
        entity_id=entity_id,
        actor="test_analyst",
        details={"source": "pytest", "severity": "high"},
    )
    db.commit()
    return record


def test_empty_audit_chain_is_valid(db):
    result = verify_audit_chain(db)

    assert result["valid"] is True
    assert result["total_records"] == 0
    assert result["verified_records"] == 0


def test_valid_audit_chain(db):
    create_audit_record(db, "EVENT_CREATED", "1001")
    create_audit_record(db, "ALERT_GENERATED", "1002")
    create_audit_record(db, "INCIDENT_CREATED", "1003")

    result = verify_audit_chain(db)

    assert result["valid"] is True
    assert result["total_records"] == 3
    assert result["verified_records"] == 3
    assert result["first_invalid_record_id"] is None


def test_detects_modified_audit_record(db):
    record = create_audit_record(db, "EVENT_CREATED", "1001")

    record.details = {
        "source": "modified",
        "severity": "critical",
    }
    db.commit()

    result = verify_audit_chain(db)

    assert result["valid"] is False
    assert result["first_invalid_record_id"] == record.id
    assert result["error"] == "Record hash mismatch."


def test_detects_modified_previous_hash(db):
    create_audit_record(db, "EVENT_CREATED", "1001")
    second_record = create_audit_record(db, "ALERT_GENERATED", "1002")

    second_record.previous_hash = "f" * 64
    db.commit()

    result = verify_audit_chain(db)

    assert result["valid"] is False
    assert result["first_invalid_record_id"] == second_record.id
    assert result["error"] == "Previous hash mismatch."


def test_detects_modified_record_hash(db):
    record = create_audit_record(db, "EVENT_CREATED", "1001")

    record.record_hash = "a" * 64
    db.commit()

    result = verify_audit_chain(db)

    assert result["valid"] is False
    assert result["first_invalid_record_id"] == record.id
    assert result["error"] == "Record hash mismatch."