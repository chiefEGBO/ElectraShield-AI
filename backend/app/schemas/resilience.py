from datetime import datetime
from pydantic import BaseModel, Field, field_validator


class BackupEndpointRequest(BaseModel):
    incident_id: int = Field(gt=0)
    primary_endpoint: str = Field(min_length=1, max_length=255)
    backup_endpoint: str = Field(min_length=1, max_length=255)
    created_by: str = Field(min_length=1, max_length=100)
    expires_at: datetime

    @field_validator("primary_endpoint", "backup_endpoint", "created_by")
    @classmethod
    def validate_non_empty_strings(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("This field cannot be empty.")
        return value

    @field_validator("expires_at")
    @classmethod
    def validate_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Expiry datetime must include a timezone.")
        return value


class ConnectionThrottlingRequest(BaseModel):
    incident_id: int = Field(gt=0)
    service_endpoint: str = Field(min_length=1, max_length=255)
    max_requests_per_minute: int = Field(gt=0)
    created_by: str = Field(min_length=1, max_length=100)
    expires_at: datetime

    @field_validator("service_endpoint", "created_by")
    @classmethod
    def validate_non_empty_strings(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("This field cannot be empty.")
        return value

    @field_validator("expires_at")
    @classmethod
    def validate_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Expiry datetime must include a timezone.")
        return value