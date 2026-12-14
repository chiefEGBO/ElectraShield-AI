import pytest

from datetime import datetime, timezone

from fastapi.testclient import TestClient
from sqlalchemy import event
from sqlalchemy.orm import Session

from backend.app.main import app
from backend.app.database.connection import engine
from backend.app.database.dependencies import get_db


@pytest.fixture
def client():

    connection = engine.connect()
    transaction = connection.begin()

    db = Session(
        bind=connection,
        expire_on_commit=False,
        join_transaction_mode="create_savepoint",
    )

    def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()

    db.close()
    transaction.rollback()
    connection.close()


def create_asset(client):

    response = client.post(
        "/api/v1/assets/",
        json={
            "asset_code": "TEST-BVAS-001",
            "name": "Test BVAS Device",
            "asset_type": "bvas_device",
            "description": "Automated test asset",
            "status": "active",
            "polling_unit_id": None,
        },
    )

    assert response.status_code == 201

    return response.json()


def create_event(client, asset_id):

    return client.post(
        "/api/v1/events/",
        json={
            "event_type": "multiple_failed_login_attempts",
            "category": "authentication",
            "severity": "high",
            "source_ip": "192.0.2.10",
            "source_identifier": "TEST-BVAS-001",
            "asset_id": asset_id,
            "polling_unit_id": None,
            "description": "Multiple unsuccessful authentication attempts.",
            "raw_data": {
                "failed_attempts": 10,
                "simulation": True,
            },
            "occurred_at": "2026-11-28T17:30:00Z",
        },
    )


def test_register_asset(client):

    response = client.post(
        "/api/v1/assets/",
        json={
            "asset_code": "TEST-BVAS-001",
            "name": "Test BVAS Device",
            "asset_type": "bvas_device",
            "description": "Automated test asset",
            "status": "active",
            "polling_unit_id": None,
        },
    )

    assert response.status_code == 201
    assert response.json()["asset_code"] == "TEST-BVAS-001"


def test_duplicate_asset_registration(client):

    create_asset(client)

    response = client.post(
        "/api/v1/assets/",
        json={
            "asset_code": "TEST-BVAS-001",
            "name": "Duplicate BVAS Device",
            "asset_type": "bvas_device",
            "status": "active",
        },
    )

    assert response.status_code == 409


def test_list_assets(client):

    create_asset(client)

    response = client.get("/api/v1/assets/")

    assert response.status_code == 200
    assert len(response.json()) >= 1


def test_get_asset(client):

    asset = create_asset(client)

    response = client.get(
        f"/api/v1/assets/{asset['id']}"
    )

    assert response.status_code == 200
    assert response.json()["asset_code"] == "TEST-BVAS-001"


def test_get_nonexistent_asset(client):

    response = client.get("/api/v1/assets/999999")

    assert response.status_code == 404


def test_ingest_security_event(client):

    asset = create_asset(client)

    response = create_event(
        client,
        asset["id"],
    )

    assert response.status_code == 201
    assert response.json()["event_type"] == "multiple_failed_login_attempts"
    assert response.json()["severity"] == "high"
    assert response.json()["asset_id"] == asset["id"]


def test_list_security_events(client):

    asset = create_asset(client)

    create_event(
        client,
        asset["id"],
    )

    response = client.get(
        "/api/v1/events/",
        params={
            "severity": "high",
            "category": "authentication",
        },
    )

    assert response.status_code == 200
    assert len(response.json()) >= 1


def test_get_security_event(client):

    asset = create_asset(client)

    event_response = create_event(
        client,
        asset["id"],
    )

    event_id = event_response.json()["id"]

    response = client.get(
        f"/api/v1/events/{event_id}"
    )

    assert response.status_code == 200
    assert response.json()["id"] == event_id


def test_event_with_nonexistent_asset(client):

    response = create_event(
        client,
        999999,
    )

    assert response.status_code == 404


def test_invalid_event_category(client):

    response = client.post(
        "/api/v1/events/",
        json={
            "event_type": "invalid_test",
            "category": "unknown_category",
            "severity": "high",
            "description": "Testing invalid category.",
            "occurred_at": "2026-11-28T17:30:00Z",
        },
    )

    assert response.status_code == 422


def test_invalid_event_ip_address(client):

    response = client.post(
        "/api/v1/events/",
        json={
            "event_type": "invalid_ip_test",
            "category": "network",
            "severity": "medium",
            "source_ip": "not-an-ip",
            "description": "Testing invalid IP validation.",
            "occurred_at": "2026-11-28T17:30:00Z",
        },
    )

    assert response.status_code == 422


def test_event_without_timezone(client):

    response = client.post(
        "/api/v1/events/",
        json={
            "event_type": "timezone_test",
            "category": "network",
            "severity": "low",
            "description": "Testing timezone validation.",
            "occurred_at": "2026-11-28T17:30:00",
        },
    )

    assert response.status_code == 422