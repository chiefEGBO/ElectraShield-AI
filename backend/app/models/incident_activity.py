from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    DateTime,
    ForeignKey,
    CheckConstraint,
    Index,
    func,
)

from sqlalchemy.orm import relationship

from backend.app.database.base import Base


class IncidentActivity(Base):

    __tablename__ = "incident_activities"

    __table_args__ = (

        CheckConstraint(
            "action IN ('status_changed', 'assigned', 'note_added')",
            name="ck_incident_activity_action",
        ),

        Index(
            "ix_incident_activities_incident_id",
            "incident_id",
        ),

        Index(
            "ix_incident_activities_created_at",
            "created_at",
        ),
    )

    id = Column(
        Integer,
        primary_key=True,
    )

    incident_id = Column(
        Integer,
        ForeignKey("incidents.id", ondelete="RESTRICT"),
        nullable=False,
    )

    action = Column(
        String(30),
        nullable=False,
    )

    previous_status = Column(
        String(30),
        nullable=True,
    )

    new_status = Column(
        String(30),
        nullable=True,
    )

    analyst_identifier = Column(
        String(100),
        nullable=False,
    )

    assigned_to = Column(
        String(100),
        nullable=True,
    )

    note = Column(
        Text,
        nullable=True,
    )

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    incident = relationship(
        "Incident",
        back_populates="activities",
    )