import ipaddress

from datetime import datetime, timezone
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
)


EventCategory = Literal[
    "authentication",
    "access_control",
    "network",
    "system_integrity",
    "application_security",
    "data_integrity",
    "availability",
    "result_integrity",
    "electoral_infrastructure",
]

EventSeverity = Literal[
    "low",
    "medium",
    "high",
    "critical",
]


class SecurityEventCreate(BaseModel):

    event_type: str = Field(
        min_length=3,
        max_length=100,
    )

    category: EventCategory

    severity: EventSeverity = "low"

    source_ip: str | None = None

    source_identifier: str | None = Field(
        default=None,
        max_length=100,
    )

    asset_id: int | None = Field(
        default=None,
        gt=0,
    )

    polling_unit_id: int | None = Field(
        default=None,
        gt=0,
    )

    description: str = Field(
        min_length=5,
    )

    raw_data: dict | None = None

    occurred_at: datetime

    @field_validator("source_ip")
    @classmethod
    def validate_source_ip(cls, value):

        if value is None:
            return value

        try:
            return str(ipaddress.ip_address(value))

        except ValueError:
            raise ValueError("Invalid IP address")

    @field_validator("occurred_at")
    @classmethod
    def validate_occurred_at(cls, value):

        if value.tzinfo is None:
            raise ValueError(
                "occurred_at must include a timezone"
            )

        return value.astimezone(timezone.utc)


class SecurityEventResponse(BaseModel):

    model_config = ConfigDict(
        from_attributes=True,
    )

    id: int
    event_type: str
    category: EventCategory
    severity: EventSeverity
    source_ip: str | None
    source_identifier: str | None
    asset_id: int | None
    polling_unit_id: int | None
    description: str
    raw_data: dict | None
    status: str
    occurred_at: datetime
    received_at: datetime