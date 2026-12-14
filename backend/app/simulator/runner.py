from typing import Any

from backend.app.simulator.client import ElectraShieldAPIClient
from backend.app.simulator.scenarios import failed_login_scenario


def run_failed_login_simulation(
    asset_id: int | None = None,
    base_url: str = "http://127.0.0.1:8765",
) -> dict[str, Any]:
    """
    Execute a synthetic failed-login scenario.

    If asset_id is not supplied, the runner selects the first
    active BVAS device from the registered infrastructure assets.
    """

    with ElectraShieldAPIClient(base_url=base_url) as client:

        # Retrieve registered active assets.
        response = client.client.get(
            "/api/v1/assets/",
            params={
                "status": "active",
                "limit": 500,
            },
        )

        response.raise_for_status()

        assets = response.json()

        # Select an appropriate asset.
        if asset_id is not None:
            selected_asset = next(
                (
                    asset for asset in assets
                    if asset["id"] == asset_id
                ),
                None,
            )

            if selected_asset is None:
                raise ValueError(
                    f"Active infrastructure asset {asset_id} not found."
                )

        else:
            selected_asset = next(
                (
                    asset for asset in assets
                    if asset["asset_type"] == "bvas_device"
                ),
                None,
            )

            if selected_asset is None:
                raise ValueError(
                    "No active BVAS device is registered."
                )

        # Generate the scenario.
        event_payload = failed_login_scenario(
            asset_id=selected_asset["id"],
            polling_unit_id=selected_asset.get("polling_unit_id"),
        )

        # Submit the event.
        event = client.submit_event(event_payload)

        # Trigger detection.
        alerts = client.process_event(event["id"])

        return {
            "scenario": "failed_login",
            "asset": selected_asset,
            "event": event,
            "alerts": alerts,
        }