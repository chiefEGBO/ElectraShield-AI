from alembic import op
import sqlalchemy as sa

revision = "9c72a1d4e610"
down_revision = "523a50ecfdde"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "ai_executions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("execution_mode", sa.String(30), nullable=False),
        sa.Column("confidence_threshold", sa.Float(), nullable=False),
        sa.Column("containment_minutes", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(30), nullable=False, server_default="completed"),
        sa.Column("events_processed", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("findings_created", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("alerts_evaluated", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("recommendations_created", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("actions_executed", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("escalated_to_analyst", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("detection_errors", sa.JSON(), nullable=False),
        sa.Column("summary", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_ai_executions_created_at", "ai_executions", ["created_at"])
    op.create_table(
        "ai_recommendations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("execution_id", sa.Integer(), sa.ForeignKey("ai_executions.id", ondelete="CASCADE"), nullable=False),
        sa.Column("alert_id", sa.Integer(), sa.ForeignKey("detection_alerts.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("incident_id", sa.Integer(), sa.ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True),
        sa.Column("proposed_action", sa.String(60), nullable=False),
        sa.Column("target_type", sa.String(50), nullable=True),
        sa.Column("target_identifier", sa.String(255), nullable=True),
        sa.Column("confidence_score", sa.Float(), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(30), nullable=False, server_default="pending"),
        sa.Column("decision_by", sa.String(100), nullable=True),
        sa.Column("decision_note", sa.Text(), nullable=True),
        sa.Column("response_action_id", sa.Integer(), sa.ForeignKey("response_actions.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_ai_recommendations_status", "ai_recommendations", ["status"])
    op.create_index("ix_ai_recommendations_alert_id", "ai_recommendations", ["alert_id"])
    op.create_index("ix_ai_recommendations_created_at", "ai_recommendations", ["created_at"])


def downgrade():
    op.drop_index("ix_ai_recommendations_created_at", table_name="ai_recommendations")
    op.drop_index("ix_ai_recommendations_alert_id", table_name="ai_recommendations")
    op.drop_index("ix_ai_recommendations_status", table_name="ai_recommendations")
    op.drop_table("ai_recommendations")
    op.drop_index("ix_ai_executions_created_at", table_name="ai_executions")
    op.drop_table("ai_executions")
