from __future__ import annotations

import hashlib
import json
import os
from typing import Any
from uuid import uuid4

import httpx


API_BASE_URL = os.getenv(
    "ELECTRASHIELD_API_URL",
    "http://127.0.0.1:8765",
).rstrip("/")

DEFAULT_TIMEOUT = float(
    os.getenv("ELECTRASHIELD_API_TIMEOUT", "10.0")
)


def _extract_error_detail(resp: httpx.Response) -> str:
    try:
        data = resp.json()

        if isinstance(data, dict):
            if "detail" in data:
                return str(data["detail"])

            if "message" in data:
                return str(data["message"])

        return resp.text[:300] or f"HTTP {resp.status_code}"

    except Exception:
        return resp.text[:300] or f"HTTP {resp.status_code}"


def _request(
    method: str,
    path: str,
    *,
    params: dict[str, Any] | None = None,
    json: dict[str, Any] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any] | list[Any]:
    url = f"{API_BASE_URL}{path}"

    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.request(
                method=method,
                url=url,
                params=params,
                json=json,
            )

            if resp.status_code >= 400:
                return {
                    "error": _extract_error_detail(resp),
                    "status_code": resp.status_code,
                }

            if resp.status_code == 204 or not resp.content:
                return {"ok": True}

            return resp.json()

    except httpx.TimeoutException:
        return {
            "error": f"Request timed out after {timeout}s ({method} {path})"
        }

    except httpx.RequestError as exc:
        return {
            "error": f"Connection error ({method} {path}): {exc}"
        }

    except Exception as exc:
        return {
            "error": f"Unexpected client error ({method} {path}): {exc}"
        }


def get_health() -> dict[str, Any]:
    res = _request("GET", "/health")
    return res if isinstance(res, dict) else {"error": "Invalid health response"}


def get_database_health() -> dict[str, Any]:
    res = _request("GET", "/health/database")
    return res if isinstance(res, dict) else {"error": "Invalid database health response"}


def _as_list(payload: Any, key: str = "items") -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]

    if isinstance(payload, dict):
        for candidate in (
            key,
            "items",
            "scenarios",
            "results",
            "data",
            "events",
            "alerts",
            "incidents",
            "assets",
            "logs",
            "records",
            "submissions",
        ):
            if isinstance(payload.get(candidate), list):
                return [
                    x for x in payload[candidate]
                    if isinstance(x, dict)
                ]

    return []


def get_events(limit: int = 200) -> list[dict[str, Any]]:
    return _as_list(
        _request(
            "GET",
            "/api/v1/events/",
            params={"limit": limit},
        )
    )


def get_alerts(limit: int = 100) -> list[dict[str, Any]]:
    safe_limit = min(max(int(limit), 1), 100)

    return _as_list(
        _request(
            "GET",
            "/api/v1/detection/alerts",
            params={"limit": safe_limit},
        )
    )


def submit_alert_action(
    alert_id: int,
    action: str,
    analyst_identifier: str,
    note: str,
) -> dict[str, Any]:
    res = _request(
        "POST",
        f"/api/v1/detection/alerts/{alert_id}/actions",
        json={
            "action": action,
            "analyst_identifier": analyst_identifier,
            "note": note,
        },
    )

    return res if isinstance(res, dict) else {
        "error": "Invalid alert action response"
    }


def escalate_alert_to_incident(
    alert_id: int,
    analyst_identifier: str = "SOC Analyst",
    note: str = "Escalated from Threat Monitoring",
) -> dict[str, Any]:
    res = _request(
        "POST",
        f"/api/v1/incidents/from-alert/{alert_id}",
        json={
            "analyst_identifier": analyst_identifier,
            "note": note,
        },
    )

    return res if isinstance(res, dict) else {
        "error": "Invalid escalation response"
    }


def get_incidents(limit: int = 200) -> list[dict[str, Any]]:
    return _as_list(
        _request(
            "GET",
            "/api/v1/incidents/",
            params={"limit": limit},
        )
    )


def get_incident_history(incident_id: int) -> list[dict[str, Any]]:
    return _as_list(
        _request(
            "GET",
            f"/api/v1/incidents/{incident_id}/history",
        )
    )


def submit_incident_activity(
    incident_id: int,
    action: str,
    analyst_identifier: str,
    new_status: str | None = None,
    assigned_to: str | None = None,
    note: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "action": action,
        "analyst_identifier": analyst_identifier,
    }

    if new_status is not None:
        payload["new_status"] = new_status

    if assigned_to is not None:
        payload["assigned_to"] = assigned_to

    if note is not None:
        payload["note"] = note

    res = _request(
        "POST",
        f"/api/v1/incidents/{incident_id}/actions",
        json=payload,
    )

    return res if isinstance(res, dict) else {
        "error": "Invalid incident activity response"
    }


def get_assets(limit: int = 1000) -> list[dict[str, Any]]:
    requested = min(max(int(limit), 1), 2500)
    rows: list[dict[str, Any]] = []
    page_size = 500
    for offset in range(0, requested, page_size):
        page_limit = min(page_size, requested - offset)
        response = _request(
            "GET", "/api/v1/assets/",
            params={"skip": offset, "limit": page_limit},
        )
        page = _as_list(response)
        rows.extend(page)
        if len(page) < page_limit:
            break
    return rows


def get_geography_statistics() -> dict[str, Any]:
    res = _request("GET", "/api/v1/geography/statistics")

    return res if isinstance(res, dict) else {
        "error": "Invalid geography statistics response"
    }


def get_states_coverage() -> dict[str, Any]:
    res = _request("GET", "/api/v1/geography/states-coverage")

    return res if isinstance(res, dict) else {
        "error": "Invalid states coverage response"
    }


def get_availability_scenarios() -> list[dict[str, Any]]:
    rows = _as_list(
        _request("GET", "/api/v1/availability/scenarios")
    )

    return rows


def run_availability_scenario(scenario_id: str) -> dict[str, Any]:
    res = _request(
        "POST",
        f"/api/v1/availability/scenarios/{scenario_id}/run",
    )

    return res if isinstance(res, dict) else {
        "error": "Invalid scenario execution response"
    }


def run_ai_playbook(
    confidence_threshold: float = 0.75,
    auto_contain: bool = True,
    containment_minutes: int = 60,
    analyst_fallback: str = "SOC Analyst",
    response_mode: str = "autonomous",
) -> dict[str, Any]:
    res = _request(
        "POST", "/api/v1/ai/playbook/execute",
        json={"confidence_threshold": confidence_threshold, "auto_contain": auto_contain,
              "containment_minutes": containment_minutes, "analyst_fallback": analyst_fallback,
              "response_mode": response_mode},
    )
    return res if isinstance(res, dict) else {"error": "Invalid AI playbook response"}


def get_ai_history(limit: int = 50) -> list[dict[str, Any]]:
    return _as_list(_request("GET", "/api/v1/ai/history", params={"limit": limit}))


def get_ai_recommendations(status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    params = {"limit": limit}
    if status:
        params["status"] = status
    return _as_list(_request("GET", "/api/v1/ai/recommendations", params=params))


def decide_ai_recommendation(recommendation_id: int, decision: str, analyst_identifier: str, note: str) -> dict[str, Any]:
    if decision not in {"approve", "reject"}:
        return {"error": "Decision must be approve or reject."}
    res = _request("POST", f"/api/v1/ai/recommendations/{recommendation_id}/{decision}",
                   json={"analyst_identifier": analyst_identifier, "note": note})
    return res if isinstance(res, dict) else {"error": "Invalid recommendation decision response"}


def get_response_actions(limit: int = 200) -> list[dict[str, Any]]:
    return _as_list(
        _request(
            "GET",
            "/api/v1/response-actions/",
            params={"limit": limit},
        )
    )


def override_response_action(
    action_id: int,
    overridden_by: str,
    override_reason: str,
) -> dict[str, Any]:
    res = _request(
        "POST",
        f"/api/v1/response-actions/{action_id}/override",
        json={
            "overridden_by": overridden_by,
            "override_reason": override_reason,
        },
    )

    return res if isinstance(res, dict) else {
        "error": "Invalid override response"
    }


def activate_backup_endpoint(
    payload: dict[str, Any],
) -> dict[str, Any]:
    res = _request(
        "POST",
        "/api/v1/resilience/backup-endpoint",
        json=payload,
    )

    return res if isinstance(res, dict) else {
        "error": "Invalid backup endpoint response"
    }


def throttle_connections(
    payload: dict[str, Any],
) -> dict[str, Any]:
    res = _request(
        "POST",
        "/api/v1/resilience/throttle-connections",
        json=payload,
    )

    return res if isinstance(res, dict) else {
        "error": "Invalid throttling response"
    }


def get_offline_submissions(limit: int = 200) -> list[dict[str, Any]]:
    return _as_list(
        _request(
            "GET",
            "/api/v1/offline-queue/submissions",
            params={"limit": limit},
        )
    )


def enqueue_sample_offline_submission(
    polling_unit_id: int = 1,
) -> dict[str, Any]:
    sub_ref = (
        f"OFFLINE-PU{polling_unit_id:03d}-"
        f"{uuid4().hex[:8].upper()}"
    )

    payload_obj = {
        "submission_reference": sub_ref,
        "service_name": "bvas-accreditation-collector",
        "polling_unit_id": polling_unit_id,
        "bvas_device_id": f"BVAS-PU-{polling_unit_id:03d}",
        "records_count": 42,
    }

    canonical = json.dumps(
        payload_obj,
        sort_keys=True,
        separators=(",", ":"),
    )

    digest = hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()

    res = _request(
        "POST",
        "/api/v1/offline-queue/submissions",
        json={
            "submission_reference": sub_ref,
            "service_name": "bvas-accreditation-collector",
            "polling_unit_id": polling_unit_id,
            "payload": payload_obj,
            "payload_hash": digest,
        },
    )

    return res if isinstance(res, dict) else {
        "error": "Invalid offline submission response"
    }


def replay_offline_submission(
    submission_id: int,
) -> dict[str, Any]:
    res = _request(
        "POST",
        f"/api/v1/offline-queue/replay/{submission_id}",
    )

    return res if isinstance(res, dict) else {
        "error": "Invalid replay response"
    }


def replay_all_offline_submissions() -> dict[str, Any]:
    res = _request(
        "POST",
        "/api/v1/offline-queue/replay-all",
    )

    return res if isinstance(res, dict) else {
        "error": "Invalid bulk replay response"
    }


def get_audit_logs(limit: int = 200) -> list[dict[str, Any]]:
    response = _request(
        "GET", "/api/v1/audit/logs", params={"limit": limit}
    )
    return _as_list(response, key="records")


def verify_audit_chain() -> dict[str, Any]:
    res = _request("POST", "/api/v1/audit/verify")

    return res if isinstance(res, dict) else {
        "error": "Invalid audit verification response"
    }