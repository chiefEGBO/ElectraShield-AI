from fastapi import FastAPI
from sqlalchemy import text

from backend.app.database.connection import engine
from backend.app.api.v1.assets import router as assets_router
from backend.app.api.v1.events import router as events_router
from backend.app.api.v1.incidents import router as incidents_router
from backend.app.api.v1.detection import router as detection_router
from backend.app.api.v1.alert_management import (
    router as alert_management_router,
)
from backend.app.api.v1.incident_activities import (
    router as incident_activities_router,
)
from backend.app.api.v1.response_actions import (
    router as response_actions_router,
)
from backend.app.api.v1.availability import router as availability_router
from backend.app.api.v1.offline_queue import router as offline_queue_router
from backend.app.api.v1.resilience import router as resilience_router
from backend.app.api.v1.audit import router as audit_router
from backend.app.api.v1.geography import router as geography_router
from backend.app.api.v1.ai_response import router as ai_response_router

app = FastAPI(
    title="ElectraShield AI",
    description="Electoral Cybersecurity Monitoring and Incident Response Platform",
    version="0.1.0",
)

app.include_router(
    assets_router,
    prefix="/api/v1",
)

app.include_router(
    events_router,
    prefix="/api/v1",
)

app.include_router(
    detection_router,
    prefix="/api/v1",
)

app.include_router(
    alert_management_router,
    prefix="/api/v1",
)

app.include_router(
    incidents_router,
    prefix="/api/v1",
)

app.include_router(
    incident_activities_router,
    prefix="/api/v1",
)

app.include_router(
    response_actions_router,
    prefix="/api/v1",
)

app.include_router(
    availability_router,
    prefix="/api/v1",
)

app.include_router(
    offline_queue_router,
    prefix="/api/v1",
)

app.include_router(
    resilience_router,
    prefix="/api/v1",
)

app.include_router(
    audit_router,
    prefix="/api/v1",
)

app.include_router(
    geography_router,
    prefix="/api/v1",
)

app.include_router(
    ai_response_router, 
    prefix="/api/v1",
)


@app.get("/")
def root():
    return {
        "project": "ElectraShield AI",
        "status": "operational",
        "message": "ElectraShield API is running.",
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "ElectraShield API",
    }


@app.get("/health/database")
def database_health_check():
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))

        return {
            "status": "healthy",
            "database": "PostgreSQL",
            "connection": "successful",
        }

    except Exception:
        return {
            "status": "unhealthy",
            "database": "PostgreSQL",
            "connection": "failed",
        }