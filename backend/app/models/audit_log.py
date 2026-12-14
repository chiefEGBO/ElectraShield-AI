from sqlalchemy import (
    Column,
    Integer,
    String,
    DateTime,
    JSON,
    Index,
    func,
)

from backend.app.database.base import Base


class AuditLog(Base):
    __tablename__ = "audit_logs"

    __table_args__ = (
        Index("ix_audit_logs_created_at", "created_at"),
        Index("ix_audit_logs_event_type", "event_type"),
        Index(
            "ix_audit_logs_entity",
            "entity_type",
            "entity_id",
        ),
    )

    id = Column(
        Integer,
        primary_key=True,
        index=True,
    )

    event_type = Column(
        String(100),
        nullable=False,
    )

    entity_type = Column(
        String(50),
        nullable=False,
    )

    entity_id = Column(
        String(100),
        nullable=False,
    )

    actor = Column(
        String(100),
        nullable=False,
    )

    details = Column(
        JSON,
        nullable=False,
        default=dict,
    )

    previous_hash = Column(
        String(64),
        nullable=False,
    )

    record_hash = Column(
        String(64),
        nullable=False,
        unique=True,
    )

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )