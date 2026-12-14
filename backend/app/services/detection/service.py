import logging
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.models.security_event import SecurityEvent
from backend.app.models.detection_alert import DetectionAlert
from backend.app.services.detection.rules import evaluate_security_event
from backend.app.ml.detection import evaluate_ml_event

logger = logging.getLogger(__name__)


def process_security_event(db: Session, event_id: int) -> list[DetectionAlert]:
    event = db.scalar(select(SecurityEvent).where(SecurityEvent.id == event_id))
    if event is None:
        raise LookupError(f"Security event with ID {event_id} was not found.")

    findings = evaluate_security_event(event)
    try:
        findings.extend(evaluate_ml_event(event))
    except Exception:
        # A model-loading or inference failure must not suppress deterministic rules.
        logger.exception("ML inference failed for security event %s", event_id)

    saved = []
    try:
        for finding in findings:
            existing = db.scalar(
                select(DetectionAlert).where(
                    DetectionAlert.event_id == event_id,
                    DetectionAlert.rule_id == finding.rule_id,
                )
            )
            if existing is not None:
                continue
            alert = DetectionAlert(
                event_id=event_id, rule_id=finding.rule_id, title=finding.title,
                description=finding.description, severity=finding.severity,
                confidence_score=finding.confidence_score, evidence=finding.evidence,
            )
            db.add(alert)
            saved.append(alert)
        if saved:
            db.commit()
            for alert in saved:
                db.refresh(alert)
        return saved
    except Exception:
        db.rollback()
        raise
