from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.app.database.dependencies import get_db

from backend.app.services.detection.availability_simulator import (
    list_availability_scenarios,
    run_availability_scenario,
)


router = APIRouter(
    prefix="/availability",
    tags=["Availability Threat Simulation"],
)


@router.get("/scenarios")
def get_availability_scenarios():

    return {
        "simulation_only": True,
        "scenarios": list_availability_scenarios(),
    }


@router.post("/scenarios/{scenario_id}/run")
def execute_availability_scenario(
    scenario_id: str,
    db: Session = Depends(get_db),
):

    try:
        result = run_availability_scenario(
            db=db,
            scenario_id=scenario_id,
        )

        return {
            "message": "Availability scenario executed successfully.",
            "simulation_only": True,

            "scenario": {
                "id": result["scenario_id"],
                "name": result["scenario_name"],
            },

            "event": {
                "id": result["event"].id,
                "status": result["event"].status,
                "event_type": result["event"].event_type,
            },

            "detection": {
                "alerts_generated": result["alerts_generated"],
                "alerts": [
                    {
                        "id": alert.id,
                        "rule_id": alert.rule_id,
                        "title": alert.title,
                        "severity": alert.severity,
                        "confidence_score": alert.confidence_score,
                    }
                    for alert in result["alerts"]
                ],
            },

            "incident_escalation": {
                "incidents_escalated": len(result["incidents"]),
                "incidents": [
                    {
                        "id": incident.id,
                        "incident_code": incident.incident_code,
                        "title": incident.title,
                        "severity": incident.severity,
                        "status": incident.status,
                        "alert_id": incident.alert_id,
                    }
                    for incident in result["incidents"]
                ],
            },
            "response_action": result.get("response_action"),
        }

    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )