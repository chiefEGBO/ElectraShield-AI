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


class AlertActivity(Base):

    __tablename__ = "alert_activities"

    __table_args__ = (
        CheckConstraint(
            "action IN ('acknowledged', 'resolved', 'false_positive')",
            name="ck_alert_activity_action",
        ),

        CheckConstraint(
            "previous_status IN "
            "('open', 'acknowledged', 'resolved', 'false_positive')",
            name="ck_alert_activity_previous_status",
        ),

        CheckConstraint(
            "new_status IN "
            "('open', 'acknowledged', 'resolved', 'false_positive')",
            name="ck_alert_activity_new_status",
        ),

        Index("ix_alert_activities_alert_id", "alert_id"),
        Index("ix_alert_activities_created_at", "created_at"),
    )

    id = Column(Integer, primary_key=True)

    alert_id = Column(
        Integer,
        ForeignKey("detection_alerts.id", ondelete="RESTRICT"),
        nullable=False,
    )

    action = Column(String(30), nullable=False)
    previous_status = Column(String(30), nullable=False)
    new_status = Column(String(30), nullable=False)

    analyst_identifier = Column(String(100), nullable=False)
    note = Column(Text, nullable=False)

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    alert = relationship(
        "DetectionAlert",
        back_populates="activities",
    )