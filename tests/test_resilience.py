import uuid

import pytest

from datetime import datetime, timedelta, timezone

from backend.app.database.connection import SessionLocal

from backend.app.models.security_event import SecurityEvent
from backend.app.models.detection_alert import DetectionAlert
from backend.app.models.incident import Incident
from backend.app.models.incident_activity import IncidentActivity
from backend.app.models.response_action import ResponseAction

from backend.app.services.resilience import (
    activate_backup_endpoint,
    activate_connection_throttling,
)

from backend.app.services.response_actions import (
    InvalidResponseActionError,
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
        severity="critical",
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
        rule_id="TEST-RESILIENCE-001",
        title="Simulated availability threat",
        description="Synthetic service disruption detected.",
        severity="critical",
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
        severity="critical",
        status="investigating",
    )

    db.add(test_incident)
    db.commit()
    db.refresh(test_incident)

    yield test_incident

    incident_id = test_incident.id
    alert_id = alert.id
    event_id = event.id

    db.query(ResponseAction).filter(
        ResponseAction.incident_id == incident_id
    ).delete(synchronize_session=False)

    db.query(IncidentActivity).filter(
        IncidentActivity.incident_id == incident_id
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


@pytest.fixture
def expires_at():

    return datetime.now(timezone.utc) + timedelta(hours=2)


def test_activate_backup_endpoint(db, incident, expires_at):

    action = activate_backup_endpoint(
        db=db,
        incident_id=incident.id,
        primary_endpoint="electoral-api-primary",
        backup_endpoint="electoral-api-backup",
        created_by="analyst_01",
        expires_at=expires_at,
    )

    assert action.id is not None
    assert action.incident_id == incident.id

    assert action.action_type == "activate_backup_endpoint"
    assert action.target_type == "service_endpoint"
    assert action.target_identifier == "electoral-api-backup"

    assert action.status == "active"
    assert action.simulation_only is True


def test_backup_endpoint_records_primary_and_backup(db, incident, expires_at):

    action = activate_backup_endpoint(
        db=db,
        incident_id=incident.id,
        primary_endpoint="primary-api",
        backup_endpoint="backup-api",
        created_by="analyst_01",
        expires_at=expires_at,
    )

    assert "primary-api" in action.reason
    assert "backup-api" in action.reason
    assert "BACKUP ENDPOINT ACTIVATION INITIATED" in action.reason


def test_activate_connection_throttling(db, incident, expires_at):

    action = activate_connection_throttling(
        db=db,
        incident_id=incident.id,
        service_endpoint="electoral-api",
        max_requests_per_minute=500,
        created_by="analyst_01",
        expires_at=expires_at,
    )

    assert action.id is not None
    assert action.incident_id == incident.id

    assert action.action_type == "throttle_connections"
    assert action.target_type == "service_endpoint"
    assert action.target_identifier == "electoral-api"

    assert action.status == "active"
    assert action.simulation_only is True

    assert "500 requests per minute" in action.reason


def test_backup_activation_creates_incident_activity(
    db,
    incident,
    expires_at,
):

    action = activate_backup_endpoint(
        db=db,
        incident_id=incident.id,
        primary_endpoint="primary-api",
        backup_endpoint="backup-api",
        created_by="analyst_01",
        expires_at=expires_at,
    )

    activity = (
        db.query(IncidentActivity)
        .filter(
            IncidentActivity.incident_id == incident.id
        )
        .order_by(IncidentActivity.id.desc())
        .first()
    )

    assert activity is not None
    assert activity.action == "note_added"
    assert "RESPONSE ACTION CREATED" in activity.note
    assert action.action_type in activity.note


def test_throttling_creates_incident_activity(
    db,
    incident,
    expires_at,
):

    action = activate_connection_throttling(
        db=db,
        incident_id=incident.id,
        service_endpoint="electoral-api",
        max_requests_per_minute=500,
        created_by="analyst_01",
        expires_at=expires_at,
    )

    activity = (
        db.query(IncidentActivity)
        .filter(
            IncidentActivity.incident_id == incident.id
        )
        .order_by(IncidentActivity.id.desc())
        .first()
    )

    assert activity is not None
    assert "RESPONSE ACTION CREATED" in activity.note
    assert action.action_type in activity.note


@pytest.mark.parametrize(
    "primary_endpoint,backup_endpoint",
    [
        ("", "backup-api"),
        ("primary-api", ""),
        ("primary-api", "primary-api"),
    ],
)
def test_reject_invalid_backup_endpoints(
    db,
    incident,
    expires_at,
    primary_endpoint,
    backup_endpoint,
):

    with pytest.raises(InvalidResponseActionError):

        activate_backup_endpoint(
            db=db,
            incident_id=incident.id,
            primary_endpoint=primary_endpoint,
            backup_endpoint=backup_endpoint,
            created_by="analyst_01",
            expires_at=expires_at,
        )


@pytest.mark.parametrize(
    "request_limit",
    [
        0,
        -1,
        True,
        1.5,
        "500",
        None,
    ],
)
def test_reject_invalid_throttling_limits(
    db,
    incident,
    expires_at,
    request_limit,
):

    with pytest.raises(InvalidResponseActionError):

        activate_connection_throttling(
            db=db,
            incident_id=incident.id,
            service_endpoint="electoral-api",
            max_requests_per_minute=request_limit,
            created_by="analyst_01",
            expires_at=expires_at,
        )


def test_reject_backup_action_for_nonexistent_incident(
    db,
    expires_at,
):

    with pytest.raises(Exception):

        activate_backup_endpoint(
            db=db,
            incident_id=999999,
            primary_endpoint="primary-api",
            backup_endpoint="backup-api",
            created_by="analyst_01",
            expires_at=expires_at,
        )