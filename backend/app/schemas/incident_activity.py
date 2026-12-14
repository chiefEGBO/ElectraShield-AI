from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


IncidentActivityAction = Literal[
    "status_changed",
    "assigned",
    "note_added",
]


class IncidentActivityCreateRequest(BaseModel):
    action: IncidentActivityAction

    analyst_identifier: str = Field(
        min_length=1,
        max_length=100,
    )

    new_status: Literal[
        "open",
        "investigating",
        "mitigated",
        "resolved",
        "false_positive",
    ] | None = None

    assigned_to: str | None = Field(
        default=None,
        max_length=100,
    )

    note: str | None = None


class IncidentActivityResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int
    action: IncidentActivityAction
    previous_status: str | None
    new_status: str | None
    analyst_identifier: str
    assigned_to: str | None
    note: str | None
    created_at: datetime