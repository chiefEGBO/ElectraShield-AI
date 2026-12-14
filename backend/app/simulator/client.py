import httpx
from typing import Any


class ElectraShieldAPIClient:
    """
    HTTP client for submitting simulated security events
    and triggering detection through the FastAPI backend.
    """

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8765",
        timeout: float = 10.0,
    ):
        self.client = httpx.Client(
            base_url=base_url.rstrip("/"),
            timeout=timeout,
        )

    def submit_event(
        self,
        event_payload: dict[str, Any],
    ) -> dict[str, Any]:
        """
        Submit a security event to the ingestion API.
        """

        response = self.client.post(
            "/api/v1/events/",
            json=event_payload,
        )

        response.raise_for_status()

        event = response.json()

        if "id" not in event:
            raise ValueError(
                "Event ingestion response does not contain an event ID."
            )

        return event

    def process_event(
        self,
        event_id: int,
    ) -> list[dict[str, Any]]:
        """
        Trigger detection for an ingested security event.
        """

        if event_id <= 0:
            raise ValueError("event_id must be a positive integer.")

        response = self.client.post(
            f"/api/v1/detection/process/{event_id}"
        )

        response.raise_for_status()

        alerts = response.json()

        if not isinstance(alerts, list):
            raise ValueError(
                "Detection API returned an unexpected response."
            )

        return alerts

    def close(self) -> None:
        """Close the HTTP client."""
        self.client.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()