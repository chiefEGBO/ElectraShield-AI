from types import SimpleNamespace
from unittest.mock import patch

from backend.app.ml.detection import evaluate_ml_event


def create_event(
    event_type="availability_metrics",
    raw_data=None,
):

    return SimpleNamespace(
        event_type=event_type,
        raw_data=raw_data or {},
    )


def test_normal_telemetry_generates_no_ml_finding():

    event = create_event(
        raw_data={
            "request_rate": 80,
            "baseline_request_rate": 80,
            "active_connections": 30,
            "connection_limit": 100,
            "latency_ms": 150,
            "baseline_latency_ms": 150,
            "http_5xx_rate": 0.01,
            "failed_transmissions": 0,
            "upload_queue_depth": 5,
            "heartbeat_age_seconds": 30,
        }
    )

    findings = evaluate_ml_event(event)

    assert findings == []


def test_anomalous_telemetry_generates_ml_finding():

    event = create_event(
        raw_data={
            "request_rate": 2500,
            "baseline_request_rate": 100,
            "active_connections": 98,
            "connection_limit": 100,
            "latency_ms": 4000,
            "baseline_latency_ms": 200,
            "http_5xx_rate": 0.75,
            "failed_transmissions": 25,
            "upload_queue_depth": 150,
            "heartbeat_age_seconds": 500,
        }
    )

    findings = evaluate_ml_event(event)

    assert len(findings) == 1

    finding = findings[0]

    assert finding.rule_id == "ML-AVAIL-001"

    assert finding.severity == "high"

    assert finding.evidence["algorithm"] == "IsolationForest"

    assert finding.evidence["detection_source"] == "machine_learning"

    assert finding.evidence["prediction"] == "anomalous"

def test_unsupported_event_generates_no_ml_finding():

    event = create_event(
        event_type="multiple_failed_login_attempts",
        raw_data={
            "failed_attempts": 20,
        },
    )

    findings = evaluate_ml_event(event)

    assert findings == []


def test_ml_detection_failure_is_not_silently_ignored():

    event = create_event()

    with patch(
        "backend.app.ml.detection.detect_availability_anomaly",
        side_effect=RuntimeError("Model unavailable"),
    ):

        try:
            evaluate_ml_event(event)
            assert False, "Expected ML detection failure"
        except RuntimeError:
            pass