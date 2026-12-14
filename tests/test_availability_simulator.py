import pytest

from backend.app.database.connection import SessionLocal

from backend.app.services.detection.availability_simulator import (
    list_availability_scenarios,
    run_availability_scenario,
    escalate_availability_alerts,
)

from backend.app.models.security_event import SecurityEvent
from backend.app.models.detection_alert import DetectionAlert
from backend.app.models.alert_activity import AlertActivity
from backend.app.models.incident import Incident
from backend.app.models.incident_activity import IncidentActivity
from backend.app.models.response_action import ResponseAction


@pytest.fixture
def db():

    session = SessionLocal()

    yield session

    session.rollback()
    session.close()


def cleanup_test_records(db, event_ids):

    if not event_ids:
        return

    try:
        events = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.id.in_(event_ids))
            .all()
        )

        for event in events:

            alerts = (
                db.query(DetectionAlert)
                .filter(DetectionAlert.event_id == event.id)
                .all()
            )

            alert_ids = [alert.id for alert in alerts]

            if not alert_ids:
                continue

            incidents = (
                db.query(Incident)
                .filter(Incident.alert_id.in_(alert_ids))
                .all()
            )

            incident_ids = [
                incident.id
                for incident in incidents
            ]

            if incident_ids:

                db.query(ResponseAction).filter(
                    ResponseAction.incident_id.in_(incident_ids)
                ).delete(synchronize_session=False)

                db.query(IncidentActivity).filter(
                    IncidentActivity.incident_id.in_(incident_ids)
                ).delete(synchronize_session=False)

                db.query(Incident).filter(
                    Incident.id.in_(incident_ids)
                ).delete(synchronize_session=False)

            db.query(AlertActivity).filter(
                AlertActivity.alert_id.in_(alert_ids)
            ).delete(synchronize_session=False)

            db.query(DetectionAlert).filter(
                DetectionAlert.id.in_(alert_ids)
            ).delete(synchronize_session=False)

        db.query(SecurityEvent).filter(
            SecurityEvent.id.in_(event_ids)
        ).delete(synchronize_session=False)

        db.commit()

    except Exception:
        db.rollback()
        raise


def test_list_availability_scenarios():

    scenarios = list_availability_scenarios()

    assert len(scenarios) == 5

    scenario_ids = {
        scenario["scenario_id"]
        for scenario in scenarios
    }

    expected_scenarios = {
        "volumetric_traffic_spike",
        "connection_exhaustion",
        "application_layer_degradation",
        "result_upload_disruption",
        "bvas_communication_interruption",
    }

    assert scenario_ids == expected_scenarios


@pytest.mark.parametrize(
    "scenario_id,expected_rule",
    [
        ("volumetric_traffic_spike", "AVAIL-001"),
        ("connection_exhaustion", "AVAIL-002"),
        ("application_layer_degradation", "AVAIL-003"),
        ("result_upload_disruption", "AVAIL-004"),
        ("bvas_communication_interruption", "AVAIL-005"),
    ],
)
def test_run_availability_scenario(
    db,
    scenario_id,
    expected_rule,
):

    event_ids = []

    try:
        result = run_availability_scenario(
            db=db,
            scenario_id=scenario_id,
        )

        event = result["event"]
        alerts = result["alerts"]
        incidents = result["incidents"]

        event_ids.append(event.id)

        assert event.id is not None
        assert event.event_type == "availability_metrics"
        assert event.category == "availability"
        assert event.status == "processed"

        assert result["simulation_only"] is True
        assert result["alerts_generated"] >= 1

        matching_alerts = [
            alert
            for alert in alerts
            if alert.rule_id == expected_rule
        ]

        assert matching_alerts

        assert len(incidents) >= 1
        assert result["incidents_created"] >= 1

        matching_alert = matching_alerts[0]

        matching_incident = next(
            (
                incident
                for incident in incidents
                if incident.alert_id == matching_alert.id
            ),
            None,
        )

        assert matching_incident is not None
        assert matching_incident.status == "open"
        assert matching_incident.severity in {"high", "critical"}

        assert matching_alert.severity in {"high", "critical"}

    finally:
        cleanup_test_records(db, event_ids)


def test_duplicate_escalation_does_not_create_duplicate_incidents(db):

    event_ids = []

    try:
        result = run_availability_scenario(
            db=db,
            scenario_id="volumetric_traffic_spike",
        )

        event = result["event"]
        event_ids.append(event.id)

        alerts = result["alerts"]

        assert len(result["incidents"]) >= 1

        original_incident = result["incidents"][0]

        existing_count = (
            db.query(Incident)
            .filter(Incident.alert_id == original_incident.alert_id)
            .count()
        )

        assert existing_count == 1

        repeated_escalation = escalate_availability_alerts(
            db=db,
            alerts=alerts,
        )

        assert len(repeated_escalation) >= 1

        repeated_incident = next(
            incident
            for incident in repeated_escalation
            if incident.alert_id == original_incident.alert_id
        )

        assert repeated_incident.id == original_incident.id

        final_count = (
            db.query(Incident)
            .filter(Incident.alert_id == original_incident.alert_id)
            .count()
        )

        assert final_count == 1

    finally:
        cleanup_test_records(db, event_ids)


def test_reject_unknown_scenario(db):

    with pytest.raises(ValueError):
        run_availability_scenario(
            db=db,
            scenario_id="unknown_attack",
        )