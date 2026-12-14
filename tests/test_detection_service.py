import pytest

from sqlalchemy import select

from backend.app.database.connection import SessionLocal

from backend.app.models.security_event import SecurityEvent
from backend.app.models.detection_alert import DetectionAlert

from backend.app.services.detection.service import (
    process_security_event,
)


@pytest.fixture
def db():

    session = SessionLocal()

    yield session

    session.rollback()
    session.close()


@pytest.fixture
def test_security_event(db):

    security_event = SecurityEvent(
        event_type="multiple_failed_login_attempts",
        category="authentication",
        severity="high",
        source_ip="192.0.2.50",
        source_identifier="TEST-BVAS-001",
        description="Automated detection service test event.",
        raw_data={
            "failed_attempts": 12,
            "simulation": True,
        },
        status="new",
        occurred_at="2026-11-29T12:00:00Z",
    )

    db.add(security_event)
    db.commit()
    db.refresh(security_event)

    yield security_event

    db.query(DetectionAlert).filter(
        DetectionAlert.event_id == security_event.id
    ).delete()

    db.delete(security_event)
    db.commit()


def test_process_security_event(db, test_security_event):

    alerts = process_security_event(
        db,
        test_security_event.id,
    )

    assert len(alerts) == 1

    assert alerts[0].rule_id == "AUTH-001"
    assert alerts[0].severity == "high"
    assert alerts[0].status == "open"


def test_prevent_duplicate_alerts(db, test_security_event):

    first_run = process_security_event(
        db,
        test_security_event.id,
    )

    second_run = process_security_event(
        db,
        test_security_event.id,
    )

    assert len(first_run) == 1
    assert len(second_run) == 0

    saved_alerts = db.scalars(
        select(DetectionAlert).where(
            DetectionAlert.event_id == test_security_event.id
        )
    ).all()

    assert len(saved_alerts) == 1


def test_nonexistent_event(db):

    with pytest.raises(LookupError):

        process_security_event(
            db,
            999999,
        )


def test_event_without_detection(db):

    security_event = SecurityEvent(
        event_type="normal_system_activity",
        category="system_integrity",
        severity="low",
        description="Normal simulated system activity.",
        raw_data={
            "simulation": True,
        },
        status="new",
        occurred_at="2026-11-29T12:00:00Z",
    )

    db.add(security_event)
    db.commit()
    db.refresh(security_event)

    alerts = process_security_event(
        db,
        security_event.id,
    )

    assert alerts == []

    db.delete(security_event)
    db.commit()