from typing import Any

from backend.app.simulator.event_factory import (
    create_failed_login_event,
)


def failed_login_scenario(
    asset_id: int,
    polling_unit_id: int | None = None,
) -> dict[str, Any]:
    """
    Simulate repeated failed login attempts against an asset.
    """

    return create_failed_login_event(
        asset_id=asset_id,
        polling_unit_id=polling_unit_id,
        failed_attempts=12,
        source_ip="198.51.100.25",
    )