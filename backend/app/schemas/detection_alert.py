from datetime import datetime
from typing import Literal, Any

from pydantic import BaseModel, ConfigDict, Field


AlertSeverity = Literal[
    "low",
    "medium",
    "high",
    "critical",
]

AlertStatus = Literal[
    "open",
    "acknowledged",
    "resolved",
    "false_positive",
]


class DetectionAlertResponse(BaseModel):

    model_config = ConfigDict(from_attributes=True)

    id: int
    event_id: int
    rule_id: str
    title: str
    description: str
    severity: AlertSeverity
    confidence_score: float = Field(ge=0, le=1)
    evidence: dict[str, Any]
    status: AlertStatus
    detected_at: datetime