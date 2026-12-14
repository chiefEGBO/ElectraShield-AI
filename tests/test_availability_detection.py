import pytest

from types import SimpleNamespace

from backend.app.services.detection.rules import (
    evaluate_security_event,
)


def create_event(raw_data):
    return SimpleNamespace(
        event_type="availability_metrics",
        raw_data=raw_data,
        source_ip="198.51.100.50",
        asset_id=1,
        polling_unit_id=101,
    )


def get_rule_ids(event):
    findings = evaluate_security_event(event)
    return {finding.rule_id for finding in findings}


# AVAIL-001: REQUEST RATE ANOMALY

def test_detect_abnormal_request_rate():

    event = create_event({
        "request_rate": 1500,
        "baseline_request_rate": 200,
        "service": "result_upload",
        "simulation": True,
    })

    findings = evaluate_security_event(event)

    assert "AVAIL-001" in {
        finding.rule_id for finding in findings
    }


def test_ignore_normal_request_rate():

    event = create_event({
        "request_rate": 300,
        "baseline_request_rate": 200,
        "service": "result_upload",
    })

    assert "AVAIL-001" not in get_rule_ids(event)


# AVAIL-002: CONNECTION EXHAUSTION

def test_detect_connection_exhaustion():

    event = create_event({
        "active_connections": 950,
        "connection_limit": 1000,
        "service": "electoral_api",
        "simulation": True,
    })

    assert "AVAIL-002" in get_rule_ids(event)


def test_ignore_normal_connection_usage():

    event = create_event({
        "active_connections": 400,
        "connection_limit": 1000,
    })

    assert "AVAIL-002" not in get_rule_ids(event)


# AVAIL-003: APPLICATION DEGRADATION

def test_detect_high_application_latency():

    event = create_event({
        "latency_ms": 2500,
        "baseline_latency_ms": 300,
        "service": "electoral_api",
    })

    assert "AVAIL-003" in get_rule_ids(event)


def test_detect_high_server_error_rate():

    event = create_event({
        "latency_ms": 200,
        "baseline_latency_ms": 200,
        "http_5xx_rate": 0.35,
        "service": "electoral_api",
    })

    assert "AVAIL-003" in get_rule_ids(event)


def test_ignore_normal_application_performance():

    event = create_event({
        "latency_ms": 200,
        "baseline_latency_ms": 150,
        "http_5xx_rate": 0.02,
    })

    assert "AVAIL-003" not in get_rule_ids(event)


# AVAIL-004: RESULT UPLOAD DISRUPTION

def test_detect_result_upload_failures():

    event = create_event({
        "service": "result_upload",
        "failed_transmissions": 8,
        "upload_queue_depth": 5,
        "simulation": True,
    })

    assert "AVAIL-004" in get_rule_ids(event)


def test_detect_result_upload_queue_accumulation():

    event = create_event({
        "service": "result_upload",
        "failed_transmissions": 0,
        "upload_queue_depth": 100,
    })

    assert "AVAIL-004" in get_rule_ids(event)


def test_ignore_normal_result_upload():

    event = create_event({
        "service": "result_upload",
        "failed_transmissions": 1,
        "upload_queue_depth": 5,
    })

    assert "AVAIL-004" not in get_rule_ids(event)


# AVAIL-005: BVAS COMMUNICATION INTERRUPTION

def test_detect_bvas_heartbeat_interruption():

    event = create_event({
        "service": "bvas",
        "device_id": "BVAS-TEST-001",
        "heartbeat_age_seconds": 180,
        "simulation": True,
    })

    assert "AVAIL-005" in get_rule_ids(event)


def test_ignore_normal_bvas_heartbeat():

    event = create_event({
        "service": "bvas",
        "device_id": "BVAS-TEST-001",
        "heartbeat_age_seconds": 30,
    })

    assert "AVAIL-005" not in get_rule_ids(event)


# INPUT VALIDATION

@pytest.mark.parametrize(
    "request_rate",
    [-10, float("nan"), float("inf"), True, "1500"],
)
def test_reject_invalid_request_rate(request_rate):

    event = create_event({
        "request_rate": request_rate,
        "baseline_request_rate": 100,
    })

    assert "AVAIL-001" not in get_rule_ids(event)


def test_multiple_availability_findings():

    event = create_event({
        "request_rate": 2000,
        "baseline_request_rate": 200,
        "active_connections": 980,
        "connection_limit": 1000,
        "latency_ms": 3000,
        "baseline_latency_ms": 200,
        "http_5xx_rate": 0.30,
        "service": "result_upload",
        "failed_transmissions": 10,
        "upload_queue_depth": 100,
        "simulation": True,
    })

    findings = evaluate_security_event(event)

    rule_ids = {finding.rule_id for finding in findings}

    assert "AVAIL-001" in rule_ids
    assert "AVAIL-002" in rule_ids
    assert "AVAIL-003" in rule_ids
    assert "AVAIL-004" in rule_ids


def test_ignore_unrelated_event_type():

    event = SimpleNamespace(
        event_type="normal_system_activity",
        raw_data={"simulation": True},
        source_ip="198.51.100.50",
        asset_id=1,
        polling_unit_id=101,
    )

    findings = evaluate_security_event(event)

    assert not any(
        finding.rule_id.startswith("AVAIL-")
        for finding in findings
    )