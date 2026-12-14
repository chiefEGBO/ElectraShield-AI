import uuid

import pytest

from datetime import datetime, timedelta, timezone

from backend.app.database.connection import SessionLocal

from backend.app.core.config import settings

from backend.app.models.security_event import SecurityEvent
from backend.app.models.detection_alert import DetectionAlert
from backend.app.models.incident import Incident
from backend.app.models.incident_activity import IncidentActivity
from backend.app.models.response_action import ResponseAction

from backend.app.services.response_actions import (
    create_response_action,
    override_response_action,
    expire_response_actions,
    list_response_actions,
    IncidentNotFoundError,
    ResponseActionNotFoundError,
    InvalidResponseActionError,
    TrustedTargetError,
)


@pytest.fixture
def db():
    session = SessionLocal()

    yield session

    session.rollback()
    session.close()


@pytest.fixture
def incident(db):
    event = SecurityEvent(
        event_type="simulated_dos_activity",
        category="availability",
        severity="high",
        source_ip="192.0.2.80",
        description="Synthetic availability attack event.",
        raw_data={"simulation": True},
        status="processed",
        occurred_at=datetime.now(timezone.utc),
    )

    db.add(event)
    db.flush()

    alert = DetectionAlert(
        event_id=event.id,
        rule_id="TEST-AVAILABILITY-001",
        title="Simulated availability threat",
        description="Synthetic DoS activity detected.",
        severity="high",
        confidence_score=0.95,
        evidence={"simulation": True},
        status="open",
    )

    db.add(alert)
    db.flush()

    test_incident = Incident(
        incident_code=f"INC-{uuid.uuid4().hex[:12].upper()}",
        alert_id=alert.id,
        title=alert.title,
        description=alert.description,
        severity="high",
        status="investigating",
    )

    db.add(test_incident)
    db.commit()
    db.refresh(test_incident)

    yield test_incident

    incident_id = test_incident.id
    alert_id = alert.id
    event_id = event.id

    db.query(IncidentActivity).filter(
        IncidentActivity.incident_id == incident_id
    ).delete(synchronize_session=False)

    db.query(ResponseAction).filter(
        ResponseAction.incident_id == incident_id
    ).delete(synchronize_session=False)

    db.query(Incident).filter(
        Incident.id == incident_id
    ).delete(synchronize_session=False)

    db.query(DetectionAlert).filter(
        DetectionAlert.id == alert_id
    ).delete(synchronize_session=False)

    db.query(SecurityEvent).filter(
        SecurityEvent.id == event_id
    ).delete(synchronize_session=False)

    db.commit()


def create_test_action(db, incident_id, **overrides):
    data = {
        "incident_id": incident_id,
        "action_type": "block_source_ip",
        "target_type": "source_ip",
        "target_identifier": "198.51.100.50",
        "reason": "Synthetic suspicious traffic.",
        "created_by": "analyst_01",
        "expires_at": datetime.now(timezone.utc) + timedelta(hours=1),
    }

    data.update(overrides)

    return create_response_action(db, **data)


def test_create_response_action(db, incident):
    action = create_test_action(db, incident.id)

    assert action.id is not None
    assert action.incident_id == incident.id
    assert action.action_type == "block_source_ip"
    assert action.status == "active"
    assert action.simulation_only is True


def test_record_creation_in_incident_history(db, incident):
    create_test_action(db, incident.id)

    activity = (
        db.query(IncidentActivity)
        .filter(IncidentActivity.incident_id == incident.id)
        .first()
    )

    assert activity is not None
    assert activity.action == "note_added"
    assert "RESPONSE ACTION CREATED" in activity.note


def test_reject_nonexistent_incident(db):
    with pytest.raises(IncidentNotFoundError):
        create_test_action(db, 999999)


def test_reject_invalid_action_type(db, incident):
    with pytest.raises(InvalidResponseActionError):
        create_test_action(
            db,
            incident.id,
            action_type="delete_election_results",
        )


def test_reject_action_on_resolved_incident(db, incident):
    incident.status = "resolved"
    db.commit()

    with pytest.raises(InvalidResponseActionError):
        create_test_action(db, incident.id)


def test_reject_trusted_ip(db, incident, monkeypatch):
    monkeypatch.setattr(
        settings,
        "TRUSTED_SOURCE_IPS",
        "192.0.2.0/24",
    )

    with pytest.raises(TrustedTargetError):
        create_test_action(
            db,
            incident.id,
            target_identifier="192.0.2.80",
        )


def test_override_response_action(db, incident):
    action = create_test_action(db, incident.id)

    overridden = override_response_action(
        db,
        action.id,
        "supervisor_01",
        "Investigation determined restriction is unnecessary.",
    )

    assert overridden.status == "overridden"
    assert overridden.overridden_by == "supervisor_01"
    assert overridden.override_reason is not None
    assert overridden.overridden_at is not None


def test_reject_override_of_nonexistent_action(db):
    with pytest.raises(ResponseActionNotFoundError):
        override_response_action(
            db,
            999999,
            "supervisor_01",
            "Test override.",
        )


def test_reject_second_override(db, incident):
    action = create_test_action(db, incident.id)

    override_response_action(
        db,
        action.id,
        "supervisor_01",
        "First override.",
    )

    with pytest.raises(InvalidResponseActionError):
        override_response_action(
            db,
            action.id,
            "supervisor_02",
            "Second override.",
        )


def test_expire_response_actions(db, incident):
    action = create_test_action(db, incident.id)

    action.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db.commit()

    count = expire_response_actions(db)

    db.refresh(action)

    assert count >= 1
    assert action.status == "expired"


def test_list_response_actions(db, incident):
    action = create_test_action(db, incident.id)

    actions = list_response_actions(
        db,
        incident_id=incident.id,
    )

    assert any(item.id == action.id for item in actions)