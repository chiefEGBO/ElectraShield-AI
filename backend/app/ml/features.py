import math


FEATURE_NAMES = [
    "request_rate_ratio",
    "connection_utilization",
    "latency_ratio",
    "http_5xx_rate",
    "failed_transmissions",
    "upload_queue_depth",
    "heartbeat_age_seconds",
]


DEFAULT_FEATURES = {
    "request_rate_ratio": 1.0,
    "connection_utilization": 0.5,
    "latency_ratio": 1.0,
    "http_5xx_rate": 0.02,
    "failed_transmissions": 0,
    "upload_queue_depth": 5,
    "heartbeat_age_seconds": 30,
}


def safe_number(value, default):
    if (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0
    ):
        return float(value)

    return float(default)


def extract_availability_features(event):
    """
    Extract numerical features from availability telemetry.

    Returns None for events that are not availability metrics.
    """

    if event.event_type != "availability_metrics":
        return None

    raw_data = event.raw_data or {}

    request_rate = safe_number(
        raw_data.get("request_rate"),
        0,
    )

    baseline_request_rate = safe_number(
        raw_data.get("baseline_request_rate"),
        0,
    )

    active_connections = safe_number(
        raw_data.get("active_connections"),
        0,
    )

    connection_limit = safe_number(
        raw_data.get("connection_limit"),
        0,
    )

    latency = safe_number(
        raw_data.get("latency_ms"),
        0,
    )

    baseline_latency = safe_number(
        raw_data.get("baseline_latency_ms"),
        0,
    )

    features = {
        "request_rate_ratio": (
            request_rate / baseline_request_rate
            if baseline_request_rate > 0
            else DEFAULT_FEATURES["request_rate_ratio"]
        ),

        "connection_utilization": (
            active_connections / connection_limit
            if connection_limit > 0
            else DEFAULT_FEATURES["connection_utilization"]
        ),

        "latency_ratio": (
            latency / baseline_latency
            if baseline_latency > 0
            else DEFAULT_FEATURES["latency_ratio"]
        ),

        "http_5xx_rate": safe_number(
            raw_data.get("http_5xx_rate"),
            DEFAULT_FEATURES["http_5xx_rate"],
        ),

        "failed_transmissions": safe_number(
            raw_data.get("failed_transmissions"),
            DEFAULT_FEATURES["failed_transmissions"],
        ),

        "upload_queue_depth": safe_number(
            raw_data.get("upload_queue_depth"),
            DEFAULT_FEATURES["upload_queue_depth"],
        ),

        "heartbeat_age_seconds": safe_number(
            raw_data.get("heartbeat_age_seconds"),
            DEFAULT_FEATURES["heartbeat_age_seconds"],
        ),
    }

    return features