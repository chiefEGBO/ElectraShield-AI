from sqlalchemy import Column, Integer, String, DateTime, JSON, ForeignKey, Text, Float, func, Index
from backend.app.database.base import Base


class AIExecution(Base):
    __tablename__ = "ai_executions"
    __table_args__ = (Index("ix_ai_executions_created_at", "created_at"),)

    id = Column(Integer, primary_key=True)
    execution_mode = Column(String(30), nullable=False)
    confidence_threshold = Column(Float, nullable=False)
    containment_minutes = Column(Integer, nullable=False)
    status = Column(String(30), nullable=False, default="completed")
    events_processed = Column(Integer, nullable=False, default=0)
    findings_created = Column(Integer, nullable=False, default=0)
    alerts_evaluated = Column(Integer, nullable=False, default=0)
    recommendations_created = Column(Integer, nullable=False, default=0)
    actions_executed = Column(Integer, nullable=False, default=0)
    escalated_to_analyst = Column(Integer, nullable=False, default=0)
    detection_errors = Column(JSON, nullable=False, default=list)
    summary = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


class AIRecommendation(Base):
    __tablename__ = "ai_recommendations"
    __table_args__ = (
        Index("ix_ai_recommendations_status", "status"),
        Index("ix_ai_recommendations_alert_id", "alert_id"),
        Index("ix_ai_recommendations_created_at", "created_at"),
    )

    id = Column(Integer, primary_key=True)
    execution_id = Column(Integer, ForeignKey("ai_executions.id", ondelete="CASCADE"), nullable=False)
    alert_id = Column(Integer, ForeignKey("detection_alerts.id", ondelete="RESTRICT"), nullable=False)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)
    proposed_action = Column(String(60), nullable=False)
    target_type = Column(String(50), nullable=True)
    target_identifier = Column(String(255), nullable=True)
    confidence_score = Column(Float, nullable=False)
    rationale = Column(Text, nullable=False)
    evidence = Column(JSON, nullable=False, default=dict)
    status = Column(String(30), nullable=False, default="pending")
    decision_by = Column(String(100), nullable=True)
    decision_note = Column(Text, nullable=True)
    response_action_id = Column(Integer, ForeignKey("response_actions.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    decided_at = Column(DateTime(timezone=True), nullable=True)
