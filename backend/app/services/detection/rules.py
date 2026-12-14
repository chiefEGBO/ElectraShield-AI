from dataclasses import dataclass
from typing import Any
import math


@dataclass(frozen=True)
class DetectionFinding:
    rule_id: str
    title: str
    description: str
    severity: str
    confidence_score: float
    evidence: dict[str, Any]


def is_valid_number(value) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0
    )


# AUTHENTICATION DETECTION

def detect_repeated_failed_logins(event) -> list[DetectionFinding]:

    if event.event_type != "multiple_failed_login_attempts":
        return []

    raw_data = event.raw_data or {}
    failed_attempts = raw_data.get("failed_attempts", 0)

    if not isinstance(failed_attempts, int) or isinstance(failed_attempts, bool):
        return []

    if failed_attempts < 5:
        return []

    severity = (
        "critical" if failed_attempts >= 20
        else "high" if failed_attempts >= 10
        else "medium"
    )

    return [
        DetectionFinding(
            rule_id="AUTH-001",
            title="Repeated Failed Authentication Attempts",
            description=(
                f"{failed_attempts} unsuccessful authentication attempts "
                "were recorded. This may indicate a brute-force attempt "
                "or attempted account compromise."
            ),
            severity=severity,
            confidence_score=0.95,
            evidence={
                "failed_attempts": failed_attempts,
                "source_ip": event.source_ip,
                "asset_id": event.asset_id,
            },
        )
    ]


# NETWORK DETECTION

def detect_network_port_scan(event) -> list[DetectionFinding]:

    if event.event_type != "port_scan_detected":
        return []

    raw_data = event.raw_data or {}
    ports_scanned = raw_data.get("ports_scanned", 0)

    if not isinstance(ports_scanned, int) or isinstance(ports_scanned, bool):
        return []

    if ports_scanned < 20:
        return []

    return [
        DetectionFinding(
            rule_id="NET-001",
            title="Suspicious Network Port Scanning",
            description=(
                f"A network source scanned {ports_scanned} ports. "
                "This activity may indicate reconnaissance against "
                "electoral infrastructure."
            ),
            severity="high",
            confidence_score=0.90,
            evidence={
                "ports_scanned": ports_scanned,
                "source_ip": event.source_ip,
                "asset_id": event.asset_id,
            },
        )
    ]


# RESULTS TRANSMISSION DETECTION

def detect_result_transmission_failures(event) -> list[DetectionFinding]:

    if event.event_type != "result_transmission_failures":
        return []

    raw_data = event.raw_data or {}
    failed_transmissions = raw_data.get("failed_transmissions", 0)

    if (
        not isinstance(failed_transmissions, int)
        or isinstance(failed_transmissions, bool)
    ):
        return []

    if failed_transmissions < 3:
        return []

    return [
        DetectionFinding(
            rule_id="RESULT-001",
            title="Repeated Results Transmission Failures",
            description=(
                f"{failed_transmissions} unsuccessful results transmissions "
                "were recorded. This may indicate a connectivity problem, "
                "service disruption or attempted interference."
            ),
            severity="high",
            confidence_score=0.90,
            evidence={
                "failed_transmissions": failed_transmissions,
                "asset_id": event.asset_id,
            },
        )
    ]


# RESULTS INTEGRITY DETECTION

def detect_results_integrity_mismatch(event) -> list[DetectionFinding]:

    if event.event_type != "result_integrity_mismatch":
        return []

    raw_data = event.raw_data or {}

    return [
        DetectionFinding(
            rule_id="INTEGRITY-001",
            title="Electoral Results Integrity Mismatch",
            description=(
                "A discrepancy was reported between submitted and "
                "collated electoral results. This requires investigation "
                "to establish its cause."
            ),
            severity="critical",
            confidence_score=0.95,
            evidence={
                "asset_id": event.asset_id,
                "polling_unit_id": event.polling_unit_id,
                "raw_data": raw_data,
            },
        )
    ]


# AVAILABILITY / DOS / DDOS DETECTION

def detect_availability_threats(event) -> list[DetectionFinding]:

    if event.event_type != "availability_metrics":
        return []

    raw_data = event.raw_data or {}
    findings = []

    # AVAIL-001: Abnormal request-rate detection

    request_rate = raw_data.get("request_rate")
    baseline_rate = raw_data.get("baseline_request_rate")

    if (
        is_valid_number(request_rate)
        and is_valid_number(baseline_rate)
        and request_rate >= 100
        and request_rate >= max(1, baseline_rate) * 3
    ):
        findings.append(
            DetectionFinding(
                rule_id="AVAIL-001",
                title="Abnormal Request Rate Detected",
                description=(
                    "Incoming request volume is significantly above "
                    "the established baseline. This may indicate a "
                    "denial-of-service attempt."
                ),
                severity="high",
                confidence_score=0.90,
                evidence={
                    "request_rate": request_rate,
                    "baseline_request_rate": baseline_rate,
                    "service": raw_data.get("service"),
                },
            )
        )

    # AVAIL-002: Connection exhaustion detection

    active_connections = raw_data.get("active_connections")
    connection_limit = raw_data.get("connection_limit")

    if (
        is_valid_number(active_connections)
        and is_valid_number(connection_limit)
        and connection_limit > 0
        and active_connections / connection_limit >= 0.90
    ):
        findings.append(
            DetectionFinding(
                rule_id="AVAIL-002",
                title="Service Connection Capacity Near Exhaustion",
                description=(
                    "Active connections have reached at least 90% "
                    "of the configured connection capacity. This "
                    "may indicate resource exhaustion."
                ),
                severity="critical",
                confidence_score=0.95,
                evidence={
                    "active_connections": active_connections,
                    "connection_limit": connection_limit,
                    "utilization": (
                        active_connections / connection_limit
                    ),
                    "service": raw_data.get("service"),
                },
            )
        )

    # AVAIL-003: Application-layer degradation detection

    latency = raw_data.get("latency_ms")
    baseline_latency = raw_data.get("baseline_latency_ms")
    error_rate = raw_data.get("http_5xx_rate")

    latency_degraded = (
        is_valid_number(latency)
        and is_valid_number(baseline_latency)
        and latency >= 1000
        and latency >= max(1, baseline_latency) * 3
    )

    errors_degraded = (
        is_valid_number(error_rate)
        and error_rate >= 0.20
    )

    if latency_degraded or errors_degraded:
        findings.append(
            DetectionFinding(
                rule_id="AVAIL-003",
                title="Application Service Degradation",
                description=(
                    "Service latency or server-error rate has exceeded "
                    "acceptable operational thresholds."
                ),
                severity="high",
                confidence_score=0.90,
                evidence={
                    "latency_ms": latency,
                    "baseline_latency_ms": baseline_latency,
                    "http_5xx_rate": error_rate,
                    "service": raw_data.get("service"),
                },
            )
        )

    # AVAIL-004: Electoral results upload disruption

    failed_transmissions = raw_data.get("failed_transmissions")
    upload_queue_depth = raw_data.get("upload_queue_depth")

    transmission_problem = (
        isinstance(failed_transmissions, int)
        and not isinstance(failed_transmissions, bool)
        and failed_transmissions >= 3
    )

    queue_problem = (
        isinstance(upload_queue_depth, int)
        and not isinstance(upload_queue_depth, bool)
        and upload_queue_depth >= 25
    )

    if (
        raw_data.get("service") == "result_upload"
        and (transmission_problem or queue_problem)
    ):
        findings.append(
            DetectionFinding(
                rule_id="AVAIL-004",
                title="Electoral Results Upload Disruption",
                description=(
                    "The result-upload service is experiencing repeated "
                    "transmission failures or an abnormally growing "
                    "upload queue."
                ),
                severity="critical",
                confidence_score=0.95,
                evidence={
                    "failed_transmissions": failed_transmissions,
                    "upload_queue_depth": upload_queue_depth,
                },
            )
        )

    # AVAIL-005: BVAS communication interruption

    heartbeat_age = raw_data.get("heartbeat_age_seconds")

    if (
        raw_data.get("service") == "bvas"
        and is_valid_number(heartbeat_age)
        and heartbeat_age >= 120
    ):
        findings.append(
            DetectionFinding(
                rule_id="AVAIL-005",
                title="BVAS Device Communication Interruption",
                description=(
                    "BVAS device has not reported a heartbeat "
                    "within the expected interval."
                ),
                severity="high",
                confidence_score=0.90,
                evidence={
                    "heartbeat_age_seconds": heartbeat_age,
                    "device_id": raw_data.get("device_id"),
                },
            )
        )

    return findings


# CENTRAL DETECTION ENGINE

def evaluate_security_event(event) -> list[DetectionFinding]:

    detection_functions = [
        detect_repeated_failed_logins,
        detect_network_port_scan,
        detect_result_transmission_failures,
        detect_results_integrity_mismatch,
        detect_availability_threats,
    ]

    findings = []

    for detection_function in detection_functions:
        findings.extend(detection_function(event))

    return findings