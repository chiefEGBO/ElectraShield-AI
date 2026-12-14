import random
from typing import Any


def generate_normal_activity(
    asset_id: int,
    polling_unit_id: int | None = None,
) -> dict[str, Any]:
    """
    Generate a synthetic normal authentication event.
    """

    if asset_id <= 0:
        raise ValueError("asset_id must be a positive integer.")

    event = {
        "event_type": "successful_login",
        "category": "authentication",
        "severity": "low",
        "source_ip": f"192.0.2.{random.randint(1, 254)}",
        "source_identifier": "SIMULATOR-NORMAL-001",
        "asset_id": asset_id,
        "description": "Simulated successful authentication.",
        "raw_data": {
            "failed_attempts": 0,
            "simulation": True,
        },
        "occurred_at": __import__(
            "datetime"
        ).datetime.now(
            __import__("datetime").timezone.utc
        ).isoformat(),
    }

    if polling_unit_id is not None:
        event["polling_unit_id"] = polling_unit_id

    return event