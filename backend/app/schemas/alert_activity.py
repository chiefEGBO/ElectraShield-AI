from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


AlertAction = Literal[
    "acknowledged",
    "resolved",
    "false_positive",
]


class AlertActionRequest(BaseModel):

    action: AlertAction

    analyst_identifier: str = Field(
        min_length=3,
        max_length=100,
    )

    note: str = Field(
        min_length=5,
        max_length=2000,
    )

    @field_validator("analyst_identifier", "note")
    @classmethod
    def strip_whitespace(cls, value: str) -> str:

        value = value.strip()

        if not value:
            raise ValueError("This field cannot be empty.")

        return value


class AlertActivityResponse(BaseModel):

    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_id: int
    action: AlertAction
    previous_status: str
    new_status: str
    analyst_identifier: str
    note: str
    created_at: datetime