from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    Float,
    DateTime,
    ForeignKey,
    JSON,
    CheckConstraint,
    UniqueConstraint,
    Index,
    func,
)

from sqlalchemy.orm import relationship

from backend.app.database.base import Base


class DetectionAlert(Base):

    __tablename__ = "detection_alerts"

    __table_args__ = (

        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_detection_alert_severity",
        ),

        CheckConstraint(
            "status IN ("
            "'open', "
            "'acknowledged', "
            "'resolved', "
            "'false_positive'"
            ")",
            name="ck_detection_alert_status",
        ),

        CheckConstraint(
            "confidence_score >= 0 AND confidence_score <= 1",
            name="ck_detection_alert_confidence",
        ),

        UniqueConstraint(
            "event_id",
            "rule_id",
            name="uq_detection_alert_event_rule",
        ),

        Index(
            "ix_detection_alerts_severity",
            "severity",
        ),

        Index(
            "ix_detection_alerts_status",
            "status",
        ),

        Index(
            "ix_detection_alerts_detected_at",
            "detected_at",
        ),
    )

    id = Column(Integer, primary_key=True)

    event_id = Column(
        Integer,
        ForeignKey("security_events.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )

    rule_id = Column(String(50), nullable=False)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)

    severity = Column(String(20), nullable=False)

    confidence_score = Column(
        Float,
        nullable=False,
    )

    evidence = Column(
        JSON,
        nullable=False,
    )

    status = Column(
        String(30),
        nullable=False,
        default="open",
        server_default="open",
    )

    detected_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    event = relationship(
        "SecurityEvent",
        back_populates="findings",
    )

    activities = relationship(
    "AlertActivity",
    back_populates="alert",
    order_by="AlertActivity.created_at",
)

    incidents = relationship(
        "Incident",
        back_populates="alert",
    )