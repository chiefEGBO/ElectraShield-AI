from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


AssetType = Literal[
    "bvas_device",
    "voter_registration_portal",
    "voter_database",
    "admin_portal",
    "results_viewing_portal",
    "results_transmission_service",
    "collation_system",
    "network_device",
    "server",
    "api_service",
    "cloud_infrastructure",
    "other",
]

AssetStatus = Literal[
    "active",
    "inactive",
    "maintenance",
    "compromised",
    "unknown",
]


class InfrastructureAssetCreate(BaseModel):

    asset_code: str = Field(
        min_length=3,
        max_length=100,
    )

    name: str = Field(
        min_length=2,
        max_length=150,
    )

    asset_type: AssetType

    description: str | None = None

    status: AssetStatus = "active"

    polling_unit_id: int | None = Field(
        default=None,
        gt=0,
    )


class InfrastructureAssetResponse(BaseModel):

    model_config = ConfigDict(
        from_attributes=True,
    )

    id: int
    asset_code: str
    name: str
    asset_type: AssetType
    description: str | None
    status: AssetStatus
    polling_unit_id: int | None