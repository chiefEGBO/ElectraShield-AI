import pytest

from sqlalchemy import select

from backend.app.database.connection import SessionLocal

from backend.app.models.security_event import SecurityEvent
from backend.app.models.detection_alert import DetectionAlert
from backend.app.models.alert_activity import AlertActivity

from backend.app.services.detection.service import (
    process_security_event,
)

from backend.app.services.detection.alert_management import (
    manage_alert,
)


@pytest.fixture
def db():

    session = SessionLocal()

    yield session

    session.rollback()
    session.close()


@pytest.fixture
def test_alert(db):

    event = SecurityEvent(
        event_type="multiple_failed_login_attempts",
        category="authentication",
        severity="high",
        source_ip="192.0.2.60",
        source_identifier="TEST-BVAS-002",
        description="Alert management test event.",
        raw_data={
            "failed_attempts": 15,
            "simulation": True,
        },
        status="new",
        occurred_at="2026-11-29T12:00:00Z",
    )

    db.add(event)
    db.commit()
    db.refresh(event)

    alerts = process_security_event(
        db,
        event.id,
    )

    alert = alerts[0]

    yield alert

    db.query(AlertActivity).filter(
        AlertActivity.alert_id == alert.id
    ).delete()

    db.delete(alert)
    db.delete(event)
    db.commit()


def test_acknowledge_alert(db, test_alert):

    activity = manage_alert(
        db=db,
        alert_id=test_alert.id,
        action="acknowledged",
        analyst_identifier="test_analyst",
        note="Investigating suspicious login activity.",
    )

    db.refresh(test_alert)

    assert test_alert.status == "acknowledged"
    assert activity.previous_status == "open"
    assert activity.new_status == "acknowledged"


def test_resolve_acknowledged_alert(db, test_alert):

    manage_alert(
        db=db,
        alert_id=test_alert.id,
        action="acknowledged",
        analyst_identifier="test_analyst",
        note="Investigation started.",
    )

    activity = manage_alert(
        db=db,
        alert_id=test_alert.id,
        action="resolved",
        analyst_identifier="test_analyst",
        note="Simulated brute-force activity confirmed.",
    )

    db.refresh(test_alert)

    assert test_alert.status == "resolved"
    assert activity.new_status == "resolved"


def test_reject_resolving_open_alert(db, test_alert):

    with pytest.raises(ValueError):

        manage_alert(
            db=db,
            alert_id=test_alert.id,
            action="resolved",
            analyst_identifier="test_analyst",
            note="Attempting an invalid transition.",
        )

    db.refresh(test_alert)

    assert test_alert.status == "open"


def test_mark_alert_as_false_positive(db, test_alert):

    manage_alert(
        db=db,
        alert_id=test_alert.id,
        action="acknowledged",
        analyst_identifier="test_analyst",
        note="Reviewing the detection.",
    )

    activity = manage_alert(
        db=db,
        alert_id=test_alert.id,
        action="false_positive",
        analyst_identifier="test_analyst",
        note="Activity was legitimate administrative testing.",
    )

    db.refresh(test_alert)

    assert test_alert.status == "false_positive"
    assert activity.new_status == "false_positive"


def test_prevent_repeated_acknowledgement(db, test_alert):

    manage_alert(
        db=db,
        alert_id=test_alert.id,
        action="acknowledged",
        analyst_identifier="test_analyst",
        note="Investigation started.",
    )

    with pytest.raises(ValueError):

        manage_alert(
            db=db,
            alert_id=test_alert.id,
            action="acknowledged",
            analyst_identifier="test_analyst",
            note="Trying to acknowledge again.",
        )

    db.refresh(test_alert)

    assert test_alert.status == "acknowledged"


def test_record_investigation_history(db, test_alert):

    manage_alert(
        db=db,
        alert_id=test_alert.id,
        action="acknowledged",
        analyst_identifier="test_analyst",
        note="Investigation started.",
    )

    manage_alert(
        db=db,
        alert_id=test_alert.id,
        action="resolved",
        analyst_identifier="test_analyst",
        note="Investigation completed.",
    )

    activities = db.scalars(
        select(AlertActivity)
        .where(AlertActivity.alert_id == test_alert.id)
        .order_by(AlertActivity.id.asc())
    ).all()

    assert len(activities) == 2

    assert activities[0].action == "acknowledged"
    assert activities[1].action == "resolved"