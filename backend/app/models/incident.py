from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    DateTime,
    ForeignKey,
    CheckConstraint,
    UniqueConstraint,
    Index,
    func,
)

from sqlalchemy.orm import relationship

from backend.app.database.base import Base


class Incident(Base):

    __tablename__ = "incidents"

    __table_args__ = (

        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_incident_severity",
        ),

        CheckConstraint(
            "status IN ("
            "'open', "
            "'investigating', "
            "'mitigated', "
            "'resolved', "
            "'false_positive'"
            ")",
            name="ck_incident_status",
        ),

        UniqueConstraint(
            "alert_id",
            name="uq_incident_alert",
        ),

        Index(
            "ix_incidents_status",
            "status",
        ),

        Index(
            "ix_incidents_severity",
            "severity",
        ),

        Index(
            "ix_incidents_created_at",
            "created_at",
        ),
    )

    id = Column(Integer, primary_key=True)

    incident_code = Column(
        String(50),
        nullable=False,
        unique=True,
    )

    alert_id = Column(
        Integer,
        ForeignKey("detection_alerts.id", ondelete="RESTRICT"),
        nullable=False,
    )

    title = Column(
        String(200),
        nullable=False,
    )

    description = Column(
        Text,
        nullable=False,
    )

    severity = Column(
        String(20),
        nullable=False,
    )

    status = Column(
        String(30),
        nullable=False,
        default="open",
        server_default="open",
    )

    assigned_to = Column(
        String(100),
        nullable=True,
    )

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    alert = relationship(
        "DetectionAlert",
        back_populates="incidents",
    )

    activities = relationship(
        "IncidentActivity",
        back_populates="incident",
        order_by="IncidentActivity.created_at",
    )

    response_actions = relationship(
    "ResponseAction",
    back_populates="incident",
    order_by="ResponseAction.created_at",
)