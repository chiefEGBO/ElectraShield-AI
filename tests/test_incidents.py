import pytest

from datetime import datetime, timezone

from backend.app.database.connection import SessionLocal

from backend.app.models.security_event import SecurityEvent
from backend.app.models.detection_alert import DetectionAlert
from backend.app.models.alert_activity import AlertActivity
from backend.app.models.incident import Incident
from backend.app.models.incident_activity import IncidentActivity

from backend.app.services.detection.service import (
    process_security_event,
)

from backend.app.services.incidents.service import (
    AlertNotFoundError,
    IncidentAlreadyExistsError,
    IncidentNotFoundError,
    create_incident_from_alert,
    get_incident,
    list_incidents,
)

from backend.app.services.incidents.activity import (
    IncidentNotFoundError as ActivityIncidentNotFoundError,
    InvalidIncidentActionError,
    manage_incident_activity,
    get_incident_history,
)


# ============================================================
# DATABASE FIXTURE
# ============================================================

@pytest.fixture
def db():

    session = SessionLocal()

    try:
        yield session

    finally:
        session.rollback()
        session.close()


# ============================================================
# TEST ALERT FIXTURE
# ============================================================

@pytest.fixture
def test_alert(db):

    event = SecurityEvent(
        event_type="multiple_failed_login_attempts",
        category="authentication",
        severity="high",
        source_ip="192.0.2.70",
        source_identifier="TEST-BVAS-INCIDENT-001",
        description="Incident management test event.",
        raw_data={
            "failed_attempts": 15,
            "simulation": True,
        },
        status="new",
        occurred_at=datetime.now(timezone.utc),
    )

    db.add(event)
    db.commit()
    db.refresh(event)

    alerts = process_security_event(
        db,
        event.id,
    )

    assert len(alerts) > 0

    alert = alerts[0]

    yield alert

    # --------------------------------------------------------
    # CLEANUP
    # Delete records in reverse foreign-key dependency order.
    # --------------------------------------------------------

    db.rollback()

    incident_ids = [
        row[0]
        for row in db.query(Incident.id)
        .filter(Incident.alert_id == alert.id)
        .all()
    ]

    if incident_ids:

        db.query(IncidentActivity).filter(
            IncidentActivity.incident_id.in_(incident_ids)
        ).delete(synchronize_session=False)

        db.query(Incident).filter(
            Incident.id.in_(incident_ids)
        ).delete(synchronize_session=False)

    db.query(AlertActivity).filter(
        AlertActivity.alert_id == alert.id
    ).delete(synchronize_session=False)

    db.query(DetectionAlert).filter(
        DetectionAlert.id == alert.id
    ).delete(synchronize_session=False)

    db.query(SecurityEvent).filter(
        SecurityEvent.id == event.id
    ).delete(synchronize_session=False)

    db.commit()


# ============================================================
# INCIDENT CREATION TESTS
# ============================================================

def test_create_incident_from_alert(db, test_alert):

    incident = create_incident_from_alert(
        db=db,
        alert_id=test_alert.id,
    )

    assert incident is not None
    assert incident.id is not None

    assert incident.alert_id == test_alert.id
    assert incident.title == test_alert.title
    assert incident.description == test_alert.description

    assert incident.severity == test_alert.severity
    assert incident.status == "open"

    assert incident.incident_code.startswith("INC-")


def test_prevent_duplicate_incidents(db, test_alert):

    first_incident = create_incident_from_alert(
        db=db,
        alert_id=test_alert.id,
    )

    assert first_incident is not None

    with pytest.raises(IncidentAlreadyExistsError):

        create_incident_from_alert(
            db=db,
            alert_id=test_alert.id,
        )


def test_reject_nonexistent_alert(db):

    with pytest.raises(AlertNotFoundError):

        create_incident_from_alert(
            db=db,
            alert_id=999999,
        )


# ============================================================
# INCIDENT RETRIEVAL TESTS
# ============================================================

def test_get_incident(db, test_alert):

    created_incident = create_incident_from_alert(
        db=db,
        alert_id=test_alert.id,
    )

    incident = get_incident(
        db=db,
        incident_id=created_incident.id,
    )

    assert incident is not None
    assert incident.id == created_incident.id

    assert incident.alert_id == test_alert.id


def test_reject_nonexistent_incident(db):

    with pytest.raises(IncidentNotFoundError):

        get_incident(
            db=db,
            incident_id=999999,
        )


def test_list_incidents(db, test_alert):

    created_incident = create_incident_from_alert(
        db=db,
        alert_id=test_alert.id,
    )

    incidents = list_incidents(db=db)

    incident_ids = [
        incident.id
        for incident in incidents
    ]

    assert created_incident.id in incident_ids


# ============================================================
# INCIDENT INVESTIGATION TESTS
# ============================================================

def test_start_incident_investigation(db, test_alert):

    incident = create_incident_from_alert(
        db=db,
        alert_id=test_alert.id,
    )

    activity = manage_incident_activity(
        db=db,
        incident_id=incident.id,
        action="status_changed",
        analyst_identifier="test_analyst",
        new_status="investigating",
    )

    db.refresh(incident)

    assert incident.status == "investigating"

    assert activity.incident_id == incident.id
    assert activity.action == "status_changed"

    assert activity.previous_status == "open"
    assert activity.new_status == "investigating"


def test_reject_invalid_status_transition(db, test_alert):

    incident = create_incident_from_alert(
        db=db,
        alert_id=test_alert.id,
    )

    with pytest.raises(InvalidIncidentActionError):

        manage_incident_activity(
            db=db,
            incident_id=incident.id,
            action="status_changed",
            analyst_identifier="test_analyst",
            new_status="resolved",
        )

    db.refresh(incident)

    assert incident.status == "open"


# ============================================================
# INCIDENT ASSIGNMENT TESTS
# ============================================================

def test_assign_incident(db, test_alert):

    incident = create_incident_from_alert(
        db=db,
        alert_id=test_alert.id,
    )

    activity = manage_incident_activity(
        db=db,
        incident_id=incident.id,
        action="assigned",
        analyst_identifier="test_analyst",
        assigned_to="security_analyst_01",
    )

    db.refresh(incident)

    assert incident.assigned_to == "security_analyst_01"

    assert activity.action == "assigned"
    assert activity.assigned_to == "security_analyst_01"


# ============================================================
# INVESTIGATION NOTE TESTS
# ============================================================

def test_add_investigation_note(db, test_alert):

    incident = create_incident_from_alert(
        db=db,
        alert_id=test_alert.id,
    )

    activity = manage_incident_activity(
        db=db,
        incident_id=incident.id,
        action="note_added",
        analyst_identifier="test_analyst",
        note="Suspicious login activity is under investigation.",
    )

    assert activity.incident_id == incident.id

    assert activity.action == "note_added"

    assert activity.note == (
        "Suspicious login activity is under investigation."
    )


def test_reject_empty_investigation_note(db, test_alert):

    incident = create_incident_from_alert(
        db=db,
        alert_id=test_alert.id,
    )

    with pytest.raises(InvalidIncidentActionError):

        manage_incident_activity(
            db=db,
            incident_id=incident.id,
            action="note_added",
            analyst_identifier="test_analyst",
            note="   ",
        )


# ============================================================
# INCIDENT HISTORY TESTS
# ============================================================

def test_record_incident_history(db, test_alert):

    incident = create_incident_from_alert(
        db=db,
        alert_id=test_alert.id,
    )

    # Start investigation.

    manage_incident_activity(
        db=db,
        incident_id=incident.id,
        action="status_changed",
        analyst_identifier="test_analyst",
        new_status="investigating",
    )

    # Assign incident.

    manage_incident_activity(
        db=db,
        incident_id=incident.id,
        action="assigned",
        analyst_identifier="test_analyst",
        assigned_to="security_analyst_01",
    )

    # Add investigation note.

    manage_incident_activity(
        db=db,
        incident_id=incident.id,
        action="note_added",
        analyst_identifier="test_analyst",
        note="Investigation activity recorded.",
    )

    history = get_incident_history(
        db=db,
        incident_id=incident.id,
    )

    assert len(history) == 3

    actions = [
        activity.action
        for activity in history
    ]

    assert actions == [
        "status_changed",
        "assigned",
        "note_added",
    ]


def test_reject_history_for_nonexistent_incident(db):

    with pytest.raises(ActivityIncidentNotFoundError):

        get_incident_history(
            db=db,
            incident_id=999999,
        )