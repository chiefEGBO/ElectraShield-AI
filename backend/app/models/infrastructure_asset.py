from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    ForeignKey,
    CheckConstraint,
    Index,
)

from sqlalchemy.orm import relationship

from backend.app.database.base import Base


class InfrastructureAsset(Base):

    __tablename__ = "infrastructure_assets"

    __table_args__ = (
        CheckConstraint(
            "asset_type IN ("
            "'bvas_device', "
            "'voter_registration_portal', "
            "'voter_database', "
            "'admin_portal', "
            "'results_viewing_portal', "
            "'results_transmission_service', "
            "'collation_system', "
            "'network_device', "
            "'server', "
            "'api_service', "
            "'cloud_infrastructure', "
            "'other'"
            ")",
            name="ck_infrastructure_asset_type",
        ),

        CheckConstraint(
            "status IN ("
            "'active', "
            "'inactive', "
            "'maintenance', "
            "'compromised', "
            "'unknown'"
            ")",
            name="ck_infrastructure_asset_status",
        ),

        Index(
            "ix_infrastructure_assets_asset_type",
            "asset_type",
        ),

        Index(
            "ix_infrastructure_assets_status",
            "status",
        ),
    )

    id = Column(
        Integer,
        primary_key=True,
    )

    asset_code = Column(
        String(100),
        nullable=False,
        unique=True,
        index=True,
    )

    name = Column(
        String(150),
        nullable=False,
    )

    asset_type = Column(
        String(50),
        nullable=False,
    )

    description = Column(
        Text,
        nullable=True,
    )

    status = Column(
        String(30),
        nullable=False,
        default="active",
    )

    polling_unit_id = Column(
        Integer,
        ForeignKey(
            "polling_units.id",
            ondelete="SET NULL",
        ),
        nullable=True,
        index=True,
    )

    polling_unit = relationship(
        "PollingUnit",
    )

    events = relationship(
        "SecurityEvent",
        back_populates="asset",
    )