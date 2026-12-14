from sqlalchemy import (
    Column,
    Integer,
    String,
    DateTime,
    JSON,
    CheckConstraint,
    UniqueConstraint,
    Index,
    func,
)

from backend.app.database.base import Base


class OfflineQueue(Base):

    __tablename__ = "offline_queue"

    __table_args__ = (

        CheckConstraint(
            "status IN ('queued', 'replayed', 'rejected')",
            name="ck_offline_queue_status",
        ),

        UniqueConstraint(
            "submission_reference",
            name="uq_offline_queue_submission_reference",
        ),

        Index(
            "ix_offline_queue_status",
            "status",
        ),

        Index(
            "ix_offline_queue_queued_at",
            "queued_at",
        ),
    )

    id = Column(
        Integer,
        primary_key=True,
    )

    submission_reference = Column(
        String(100),
        nullable=False,
    )

    service_name = Column(
        String(100),
        nullable=False,
    )

    payload = Column(
        JSON,
        nullable=False,
    )

    payload_hash = Column(
        String(64),
        nullable=False,
    )

    status = Column(
        String(20),
        nullable=False,
        default="queued",
        server_default="queued",
    )

    replay_attempts = Column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
    )

    queued_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    replayed_at = Column(
        DateTime(timezone=True),
        nullable=True,
    )