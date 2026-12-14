from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    DateTime,
    ForeignKey,
    JSON,
    CheckConstraint,
    Index,
    func,
)

from sqlalchemy.orm import relationship

from backend.app.database.base import Base


class SecurityEvent(Base):

    __tablename__ = "security_events"

    __table_args__ = (
        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_security_event_severity",
        ),

        CheckConstraint(
            "category IN ("
            "'authentication', "
            "'access_control', "
            "'network', "
            "'system_integrity', "
            "'application_security', "
            "'data_integrity', "
            "'availability', "
            "'result_integrity', "
            "'electoral_infrastructure'"
            ")",
            name="ck_security_event_category",
        ),

        CheckConstraint(
            "status IN ('new', 'processed', 'ignored')",
            name="ck_security_event_status",
        ),

        Index("ix_security_events_severity", "severity"),
        Index("ix_security_events_category", "category"),
        Index("ix_security_events_status", "status"),
        Index("ix_security_events_occurred_at", "occurred_at"),
    )

    id = Column(
        Integer,
        primary_key=True,
    )

    event_type = Column(
        String(100),
        nullable=False,
        index=True,
    )

    category = Column(
        String(40),
        nullable=False,
    )

    severity = Column(
        String(20),
        nullable=False,
        default="low",
    )

    source_ip = Column(
        String(45),
        nullable=True,
    )

    source_identifier = Column(
        String(100),
        nullable=True,
    )

    asset_id = Column(
        Integer,
        ForeignKey(
            "infrastructure_assets.id",
            ondelete="SET NULL",
        ),
        nullable=True,
        index=True,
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

    description = Column(
        Text,
        nullable=False,
    )

    raw_data = Column(
        JSON,
        nullable=True,
    )

    status = Column(
        String(20),
        nullable=False,
        default="new",
    )

    occurred_at = Column(
        DateTime(timezone=True),
        nullable=False,
    )

    received_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    asset = relationship(
        "InfrastructureAsset",
        back_populates="events",
    )

    findings = relationship(
    "DetectionAlert",
    back_populates="event",
)