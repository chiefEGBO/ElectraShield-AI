from datetime import datetime, timezone
from ipaddress import IPv4Address
from typing import Any


def create_failed_login_event(
    asset_id: int,
    polling_unit_id: int | None = None,
    failed_attempts: int = 12,
    source_ip: str = "198.51.100.25",
) -> dict[str, Any]:
    """
    Create a synthetic failed-login security event.

    The event represents aggregated failed authentication attempts
    against a registered electoral infrastructure asset.
    """

    if asset_id <= 0:
        raise ValueError("asset_id must be a positive integer.")

    if polling_unit_id is not None and polling_unit_id <= 0:
        raise ValueError("polling_unit_id must be a positive integer.")

    if failed_attempts < 5:
        raise ValueError("failed_attempts must be at least 5.")

    # Validate the supplied IPv4 address.
    IPv4Address(source_ip)

    event = {
        "event_type": "multiple_failed_login_attempts",
        "category": "authentication",
        "severity": "low",
        "source_ip": source_ip,
        "source_identifier": "SIMULATOR-AUTH-001",
        "asset_id": asset_id,
        "description": (
            f"Simulated detection of {failed_attempts} "
            "failed authentication attempts."
        ),
        "raw_data": {
            "failed_attempts": failed_attempts,
            "simulation": True,
        },
        "occurred_at": datetime.now(timezone.utc).isoformat(),
    }

    if polling_unit_id is not None:
        event["polling_unit_id"] = polling_unit_id

    return event