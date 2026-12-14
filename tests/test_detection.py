from types import SimpleNamespace

from backend.app.services.detection.rules import (
    evaluate_security_event,
)


def create_event(event_type, raw_data):

    return SimpleNamespace(
        event_type=event_type,
        raw_data=raw_data,
        source_ip="192.0.2.10",
        asset_id=1,
        polling_unit_id=None,
    )


def test_detect_repeated_failed_logins():

    event = create_event(
        "multiple_failed_login_attempts",
        {
            "failed_attempts": 12,
            "simulation": True,
        },
    )

    findings = evaluate_security_event(event)

    assert len(findings) == 1
    assert findings[0].rule_id == "AUTH-001"
    assert findings[0].severity == "high"


def test_ignore_low_failed_login_count():

    event = create_event(
        "multiple_failed_login_attempts",
        {
            "failed_attempts": 3,
        },
    )

    findings = evaluate_security_event(event)

    assert findings == []


def test_detect_network_port_scan():

    event = create_event(
        "port_scan_detected",
        {
            "ports_scanned": 50,
            "simulation": True,
        },
    )

    findings = evaluate_security_event(event)

    assert len(findings) == 1
    assert findings[0].rule_id == "NET-001"


def test_detect_result_transmission_failures():

    event = create_event(
        "result_transmission_failures",
        {
            "failed_transmissions": 5,
            "simulation": True,
        },
    )

    findings = evaluate_security_event(event)

    assert len(findings) == 1
    assert findings[0].rule_id == "RESULT-001"


def test_detect_results_integrity_mismatch():

    event = create_event(
        "result_integrity_mismatch",
        {
            "submitted_votes": 450,
            "collated_votes": 420,
            "simulation": True,
        },
    )

    findings = evaluate_security_event(event)

    assert len(findings) == 1
    assert findings[0].rule_id == "INTEGRITY-001"
    assert findings[0].severity == "critical"


def test_ignore_unrecognised_event():

    event = create_event(
        "normal_system_activity",
        {
            "simulation": True,
        },
    )

    findings = evaluate_security_event(event)

    assert findings == []