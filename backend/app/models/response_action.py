from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    DateTime,
    ForeignKey,
    Boolean,
    CheckConstraint,
    Index,
    func,
)

from sqlalchemy.orm import relationship

from backend.app.database.base import Base


class ResponseAction(Base):

    __tablename__ = "response_actions"

    __table_args__ = (

        CheckConstraint(
            "action_type IN ("
            "'block_source_ip', "
            "'restrict_account', "
            "'terminate_session', "
            "'rate_limit_api', "
            "'reject_device', "
            "'suspend_access', "
            "'flag_results_for_review', "
            "'activate_offline_queue', "
            "'activate_backup_endpoint', "
            "'throttle_connections'"
            ")",
            name="ck_response_action_type",
        ),

        CheckConstraint(
            "status IN ("
            "'active', "
            "'expired', "
            "'overridden'"
            ")",
            name="ck_response_action_status",
        ),

        CheckConstraint(
            "simulation_only = TRUE",
            name="ck_response_action_simulation_only",
        ),

        Index(
            "ix_response_actions_incident_id",
            "incident_id",
        ),

        Index(
            "ix_response_actions_status",
            "status",
        ),

        Index(
            "ix_response_actions_expires_at",
            "expires_at",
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

    action_type = Column(
        String(50),
        nullable=False,
    )

    target_type = Column(
        String(50),
        nullable=False,
    )

    target_identifier = Column(
        String(255),
        nullable=False,
    )

    reason = Column(
        Text,
        nullable=False,
    )

    status = Column(
        String(30),
        nullable=False,
        default="active",
        server_default="active",
    )

    simulation_only = Column(
        Boolean,
        nullable=False,
        default=True,
        server_default="true",
    )

    created_by = Column(
        String(100),
        nullable=False,
    )

    overridden_by = Column(
        String(100),
        nullable=True,
    )

    override_reason = Column(
        Text,
        nullable=True,
    )

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    expires_at = Column(
        DateTime(timezone=True),
        nullable=False,
    )

    overridden_at = Column(
        DateTime(timezone=True),
        nullable=True,
    )

    incident = relationship(
        "Incident",
        back_populates="response_actions",
    )