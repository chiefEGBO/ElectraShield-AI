from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


ActionType = Literal[
    "block_source_ip",
    "restrict_account",
    "terminate_session",
    "rate_limit_api",
    "reject_device",
    "suspend_access",
    "flag_results_for_review",
    "activate_offline_queue",
    "activate_backup_endpoint",
    "throttle_connections",
]

TargetType = Literal[
    "source_ip",
    "account",
    "session",
    "api_endpoint",
    "bvas_device",
    "service",
    "result_submission",
    "upload_service",
    "service_endpoint",
]

ActionStatus = Literal[
    "active",
    "expired",
    "overridden",
]


class ResponseActionCreateRequest(BaseModel):
    incident_id: int = Field(gt=0)
    action_type: ActionType
    target_type: TargetType
    target_identifier: str = Field(min_length=1, max_length=255)
    reason: str = Field(min_length=1)
    created_by: str = Field(min_length=1, max_length=100)
    expires_at: datetime


class ResponseActionOverrideRequest(BaseModel):
    overridden_by: str = Field(min_length=1, max_length=100)
    override_reason: str = Field(min_length=1)


class ResponseActionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int
    action_type: ActionType
    target_type: TargetType
    target_identifier: str
    reason: str
    status: ActionStatus
    created_by: str
    overridden_by: str | None
    override_reason: str | None
    created_at: datetime
    expires_at: datetime
    overridden_at: datetime | None