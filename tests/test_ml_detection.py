from types import SimpleNamespace

from backend.app.ml.anomaly_detector import (
    detect_availability_anomaly,
)


def create_event(raw_data):

    return SimpleNamespace(
        event_type="availability_metrics",
        raw_data=raw_data,
    )


def test_normal_telemetry():

    event = create_event({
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
    })

    result = detect_availability_anomaly(event)

    assert result is not None

    assert result["algorithm"] == "IsolationForest"

    assert result["prediction"] == "normal"

    assert result["is_anomaly"] is False


def test_anomalous_telemetry():

    event = create_event({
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
    })

    result = detect_availability_anomaly(event)

    assert result is not None

    assert result["prediction"] == "anomalous"

    assert result["is_anomaly"] is True


def test_unsupported_event_type():

    event = SimpleNamespace(
        event_type="multiple_failed_login_attempts",
        raw_data={
            "failed_attempts": 15,
        },
    )

    result = detect_availability_anomaly(event)

    assert result is None


def test_anomaly_score_is_numeric():

    event = create_event({
        "request_rate": 2000,
        "baseline_request_rate": 100,
        "active_connections": 95,
        "connection_limit": 100,
        "latency_ms": 3000,
        "baseline_latency_ms": 200,
    })

    result = detect_availability_anomaly(event)

    assert isinstance(
        result["anomaly_score"],
        float,
    )

    assert isinstance(
        result["decision_score"],
        float,
    )