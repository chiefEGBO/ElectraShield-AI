from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


IncidentSeverity = Literal["low", "medium", "high", "critical"]

IncidentStatus = Literal[
    "open",
    "investigating",
    "mitigated",
    "resolved",
    "false_positive",
]


class IncidentCreateRequest(BaseModel):
    assigned_to: str | None = Field(
        default=None,
        max_length=100,
    )


class IncidentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_code: str
    alert_id: int
    title: str
    description: str
    severity: IncidentSeverity
    status: IncidentStatus
    assigned_to: str | None
    created_at: datetime
    updated_at: datetime