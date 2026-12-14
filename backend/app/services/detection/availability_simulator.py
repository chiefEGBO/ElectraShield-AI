from datetime import datetime, timezone, timedelta

from sqlalchemy.orm import Session

from backend.app.models.security_event import SecurityEvent
from backend.app.models.incident import Incident

from backend.app.services.detection.service import process_security_event

from backend.app.services.response_actions import create_response_action, InvalidResponseActionError, TrustedTargetError

from backend.app.services.incidents.service import (
    create_incident_from_alert,
    IncidentAlreadyExistsError,
)


ESCALATION_SEVERITIES = {"high", "critical"}


AVAILABILITY_SCENARIOS = {
    "volumetric_traffic_spike": {
        "name": "Volumetric Traffic Spike",
        "description": "Simulates an abnormal increase in incoming requests.",
        "severity": "high",
        "source_ip": "198.51.100.10",
        "raw_data": {
            "service": "electoral_api",
            "request_rate": 2500,
            "baseline_request_rate": 200,
            "active_connections": 850,
            "connection_limit": 1000,
            "latency_ms": 900,
            "baseline_latency_ms": 200,
            "http_5xx_rate": 0.19,
            "simulation": True,
        },
    },

    "connection_exhaustion": {
        "name": "Connection Exhaustion",
        "description": "Simulates exhaustion of available service connections.",
        "severity": "critical",
        "source_ip": "198.51.100.20",
        "raw_data": {
            "service": "electoral_api",
            "active_connections": 980,
            "connection_limit": 1000,
            "latency_ms": 900,
            "baseline_latency_ms": 200,
            "http_5xx_rate": 0.19,
            "simulation": True,
        },
    },

    "application_layer_degradation": {
        "name": "Application Layer Degradation",
        "description": "Simulates increased application latency and server errors.",
        "severity": "high",
        "source_ip": "198.51.100.30",
        "raw_data": {
            "service": "electoral_api",
            "latency_ms": 3500,
            "baseline_latency_ms": 200,
            "http_5xx_rate": 0.35,
            "active_connections": 850,
            "connection_limit": 1000,
            "simulation": True,
        },
    },

    "result_upload_disruption": {
        "name": "Electoral Results Upload Disruption",
        "description": "Simulates repeated result-upload failures and queue accumulation.",
        "severity": "critical",
        "source_ip": "198.51.100.40",
        "raw_data": {
            "service": "result_upload",
            "failed_transmissions": 15,
            "upload_queue_depth": 120,
            "latency_ms": 900,
            "baseline_latency_ms": 200,
            "http_5xx_rate": 0.19,
            "simulation": True,
        },
    },

    "bvas_communication_interruption": {
        "name": "BVAS Communication Interruption",
        "description": "Simulates interrupted communication with a BVAS device.",
        "severity": "high",
        "source_ip": None,
        "raw_data": {
            "service": "bvas",
            "device_id": "BVAS-SIM-001",
            "heartbeat_age_seconds": 300,
            "failed_transmissions": 8,
            "upload_queue_depth": 60,
            "latency_ms": 900,
            "baseline_latency_ms": 200,
            "http_5xx_rate": 0.19,
            "simulation": True,
        },
    },
}


def list_availability_scenarios() -> list[dict]:

    return [
        {
            "scenario_id": scenario_id,
            "name": scenario["name"],
            "description": scenario["description"],
            "severity": scenario["severity"],
        }
        for scenario_id, scenario in AVAILABILITY_SCENARIOS.items()
    ]


def escalate_availability_alerts(
    db: Session,
    alerts: list,
) -> list[Incident]:

    escalated_incidents = []

    for alert in alerts:

        if alert.severity not in ESCALATION_SEVERITIES:
            continue

        try:
            incident = create_incident_from_alert(
                db=db,
                alert_id=alert.id,
            )

            escalated_incidents.append(incident)

        except IncidentAlreadyExistsError:

            existing_incident = (
                db.query(Incident)
                .filter(Incident.alert_id == alert.id)
                .first()
            )

            if existing_incident is not None:
                escalated_incidents.append(existing_incident)

    return escalated_incidents


def run_availability_scenario(
    db: Session,
    scenario_id: str,
) -> dict:

    scenario = AVAILABILITY_SCENARIOS.get(scenario_id)

    if scenario is None:
        raise ValueError(
            f"Unknown availability scenario: {scenario_id}"
        )

    event = SecurityEvent(
        event_type="availability_metrics",
        category="availability",
        severity=scenario["severity"],
        source_ip=scenario["source_ip"],
        source_identifier=f"SIMULATOR-{scenario_id.upper()}",
        description=scenario["description"],
        raw_data={
            **scenario["raw_data"],
            "scenario_id": scenario_id,
            "simulation": True,
        },
        status="new",
        occurred_at=datetime.now(timezone.utc),
    )

    try:
        db.add(event)
        db.commit()
        db.refresh(event)

        alerts = process_security_event(
            db=db,
            event_id=event.id,
        )

        escalated_incidents = escalate_availability_alerts(
            db=db,
            alerts=alerts,
        )

        response_action = None
        scenario_policy = {
            "volumetric_traffic_spike": ("AVAIL-001", "throttle_connections", "service_endpoint", "https://electoral-api.electrashield.local"),
            "connection_exhaustion": ("AVAIL-002", "throttle_connections", "service_endpoint", "https://electoral-api.electrashield.local"),
            "application_layer_degradation": ("AVAIL-003", "activate_backup_endpoint", "service_endpoint", "https://electoral-api-standby.electrashield.local"),
            "result_upload_disruption": ("AVAIL-004", "activate_offline_queue", "upload_service", "result_upload"),
            "bvas_communication_interruption": ("AVAIL-005", "reject_device", "bvas_device", "BVAS-SIM-001"),
        }
        expected_rule, action_type, target_type, target = scenario_policy[scenario_id]
        matching_alert = next((item for item in alerts if item.rule_id == expected_rule), None)
        matching_incident = next((item for item in escalated_incidents if matching_alert and item.alert_id == matching_alert.id), None)
        if matching_incident:
            try:
                response_action = create_response_action(
                    db=db,
                    incident_id=matching_incident.id,
                    action_type=action_type,
                    target_type=target_type,
                    target_identifier=target,
                    reason=f"Availability playbook selected {action_type} for {scenario['name']} based on rule {expected_rule}.",
                    created_by="Availability-Monitor",
                    expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
                )
            except (InvalidResponseActionError, TrustedTargetError):
                response_action = None

        event.status = "processed"
        db.commit()
        db.refresh(event)

    except Exception:
        db.rollback()
        raise

    return {
        "scenario_id": scenario_id,
        "scenario_name": scenario["name"],
        "event": event,
        "alerts": alerts,
        "alerts_generated": len(alerts),
        "incidents": escalated_incidents,
        "incidents_created": len(escalated_incidents),
        "response_action": ({
            "id": response_action.id,
            "action_type": response_action.action_type,
            "target_type": response_action.target_type,
            "target_identifier": response_action.target_identifier,
            "status": response_action.status,
            "expires_at": response_action.expires_at.isoformat(),
        } if response_action else None),
        "simulation_only": True,
    }