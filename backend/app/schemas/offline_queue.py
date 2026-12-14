from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, ConfigDict


class OfflineSubmissionCreate(BaseModel):

    submission_reference: str = Field(
        min_length=1,
        max_length=100,
    )

    service_name: str = Field(
        min_length=1,
        max_length=100,
    )

    payload: dict[str, Any] = Field(
        min_length=1,
    )


class OfflineSubmissionResponse(BaseModel):

    model_config = ConfigDict(from_attributes=True)

    id: int
    submission_reference: str
    service_name: str
    payload: dict[str, Any]
    payload_hash: str
    status: str
    replay_attempts: int
    queued_at: datetime
    replayed_at: datetime | None = None


class OfflineQueueStatistics(BaseModel):

    total_submissions: int
    queued: int
    replayed: int
    rejected: int