from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.audit.logger import record_audit_event
from backend.app.database.dependencies import get_db
from backend.app.models.ai_execution import AIExecution, AIRecommendation
from backend.app.models.detection_alert import DetectionAlert
from backend.app.models.incident import Incident
from backend.app.models.incident_activity import IncidentActivity
from backend.app.models.response_action import ResponseAction
from backend.app.models.security_event import SecurityEvent
from backend.app.services.detection.service import process_security_event
from backend.app.services.response_actions import (
    create_response_action, InvalidResponseActionError,
    IncidentNotFoundError, TrustedTargetError,
)

router = APIRouter(prefix="/ai", tags=["AI/ML Autonomous Response"])
AI_ENGINE = "ElectraShield-AI-Engine"
ACTIVE_INCIDENT_STATUSES = {"open", "investigating", "mitigated"}


class AIPlaybookRequest(BaseModel):
    confidence_threshold: float = Field(default=0.75, ge=0.0, le=1.0)
    auto_contain: bool = True
    containment_minutes: int = Field(default=60, ge=5, le=1440)
    response_mode: str = Field(default="autonomous", pattern="^(autonomous|analyst_approval)$")
    analyst_fallback: str = Field(default="SOC Analyst", min_length=3, max_length=100)


class RecommendationDecision(BaseModel):
    analyst_identifier: str = Field(min_length=2, max_length=100)
    note: str = Field(min_length=3, max_length=1000)


def _process_events(db: Session) -> dict:
    events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.status == "new")
        .order_by(SecurityEvent.id.asc())
        .limit(250)
        .all()
    )
    processed = created = 0
    errors = []
    for event in events:
        event_id = event.id
        try:
            new_alerts = process_security_event(db, event_id) or []
            created += len(new_alerts)
            event.status = "processed"
            db.commit()
            processed += 1
        except Exception as exc:
            db.rollback()
            errors.append({"event_id": event_id, "error": str(exc)})
    return {"events_processed": processed, "findings_created": created, "detection_errors": errors}


def _incident_for_alert(db: Session, alert: DetectionAlert, assigned_to: str) -> Incident:
    incident = db.query(Incident).filter(Incident.alert_id == alert.id).first()
    if incident:
        return incident
    incident = Incident(
        incident_code=f"INC-{uuid4().hex[:12].upper()}", alert_id=alert.id,
        title=alert.title, description=alert.description or alert.title,
        severity=alert.severity, status="investigating", assigned_to=assigned_to,
    )
    db.add(incident)
    db.flush()
    db.add(IncidentActivity(incident_id=incident.id, action="note_added",
        analyst_identifier=AI_ENGINE, note=f"AI analysis correlated alert {alert.id} with this incident."))
    record_audit_event(db, "AI_INCIDENT_CORRELATED", "incident", incident.id, AI_ENGINE,
        {"alert_id": alert.id, "severity": alert.severity})
    db.commit()
    db.refresh(incident)
    return incident


def _target_for(alert: DetectionAlert, event: SecurityEvent | None):
    if event is None:
        return None, None, "analyst_investigation"

    raw = event.raw_data if isinstance(event.raw_data, dict) else {}
    rule_id = str(alert.rule_id or "").upper()
    service = str(raw.get("service") or "electoral_api")
    service_endpoint = str(
        raw.get("service_endpoint") or "https://electoral-api.electrashield.local"
    )

    if rule_id in {"NET-001", "NET-PORT-001"} and event.source_ip:
        return "source_ip", event.source_ip, "block_source_ip"

    if rule_id == "AUTH-001":
        attempts = int(raw.get("failed_attempts") or 0)
        if attempts >= 10 and event.source_ip:
            return "source_ip", event.source_ip, "block_source_ip"
        account = raw.get("account_id") or raw.get("username")
        if account:
            return "account", str(account), "restrict_account"
        return None, None, "analyst_investigation"

    if rule_id in {"AVAIL-001", "AVAIL-002"}:
        return "service_endpoint", service_endpoint, "throttle_connections"

    if rule_id == "ML-AVAIL-001":
        if service == "result_upload":
            return "upload_service", "result_upload", "activate_offline_queue"
        if service == "bvas":
            return "bvas_device", str(raw.get("device_id") or "BVAS-SIM-001"), "reject_device"
        if float(raw.get("active_connections") or 0) >= float(raw.get("connection_limit") or 1) * 0.9:
            return "service_endpoint", service_endpoint, "throttle_connections"
        if float(raw.get("request_rate") or 0) >= float(raw.get("baseline_request_rate") or 1) * 3:
            return "service_endpoint", service_endpoint, "throttle_connections"
        if float(raw.get("latency_ms") or 0) >= float(raw.get("baseline_latency_ms") or 1) * 5:
            return "service_endpoint", "https://electoral-api-standby.electrashield.local", "activate_backup_endpoint"
        return None, None, "analyst_investigation"

    if rule_id == "AVAIL-003":
        backup = str(raw.get("backup_endpoint") or "https://electoral-api-standby.electrashield.local")
        return "service_endpoint", backup, "activate_backup_endpoint"

    if rule_id == "AVAIL-004":
        return "upload_service", str(raw.get("service") or "result_upload"), "activate_offline_queue"

    if rule_id == "AVAIL-005":
        device = raw.get("device_id") or event.source_identifier
        if device:
            return "bvas_device", str(device), "reject_device"
        return None, None, "analyst_investigation"

    if rule_id == "RESULT-001":
        reference = raw.get("submission_reference") or raw.get("result_submission_id")
        if reference is not None:
            return "result_submission", str(reference), "flag_results_for_review"
        return "upload_service", service, "activate_offline_queue"

    if rule_id == "INTEGRITY-001":
        reference = raw.get("submission_reference") or raw.get("result_submission_id")
        if reference is not None:
            return "result_submission", str(reference), "flag_results_for_review"

    return None, None, "analyst_investigation"



def _recommendation_rationale(alert: DetectionAlert, event: SecurityEvent | None, action_type: str, target: str | None) -> str:
    action_labels = {
        "block_source_ip": "Block the suspicious source IP",
        "restrict_account": "Restrict the affected account",
        "throttle_connections": "Throttle the affected service",
        "activate_backup_endpoint": "Switch traffic to the backup endpoint",
        "activate_offline_queue": "Queue submissions until connectivity recovers",
        "reject_device": "Isolate the affected BVAS device",
        "flag_results_for_review": "Hold the result submission for integrity review",
        "analyst_investigation": "Escalate for analyst investigation",
    }
    confidence = float(alert.confidence_score or 0)
    source = event.source_identifier if event else None
    source = source or (event.source_ip if event else None) or "unidentified source"
    target_text = f" Target: {target}." if target else " No safe response target was identified."
    return (
        f"{alert.title}. {str(alert.severity).title()} severity, confidence {confidence:.2f}. "
        f"{action_labels.get(action_type, 'Review the alert')}. Source: {source}."
        f"{target_text}"
    )


def _serialize_recommendation(r: AIRecommendation) -> dict:
    return {"id": r.id, "execution_id": r.execution_id, "alert_id": r.alert_id,
        "incident_id": r.incident_id, "proposed_action": r.proposed_action,
        "target_type": r.target_type, "target_identifier": r.target_identifier,
        "confidence_score": r.confidence_score, "rationale": r.rationale,
        "evidence": r.evidence, "status": r.status, "decision_by": r.decision_by,
        "decision_note": r.decision_note, "response_action_id": r.response_action_id,
        "created_at": r.created_at.isoformat() if r.created_at else None,
        "decided_at": r.decided_at.isoformat() if r.decided_at else None}


@router.post("/playbook/execute")
def execute_ai_playbook(payload: AIPlaybookRequest, db: Session = Depends(get_db)):
    try:
        detection = _process_events(db)
        alerts = db.query(DetectionAlert).filter(DetectionAlert.status == "open").order_by(DetectionAlert.id.desc()).limit(100).all()
        execution = AIExecution(execution_mode=payload.response_mode, confidence_threshold=payload.confidence_threshold,
            containment_minutes=payload.containment_minutes, detection_errors=detection["detection_errors"], summary={})
        db.add(execution)
        db.flush()
        created_recommendations = []
        recommendation_signatures = set()
        executed = []
        escalated = 0
        skipped = 0
        ml_seen = 0
        expires = datetime.now(timezone.utc) + timedelta(minutes=payload.containment_minutes)

        for alert in alerts:
            if str(alert.rule_id or "").upper().startswith("ML-"):
                ml_seen += 1
            confidence = float(alert.confidence_score or 0)
            event = db.query(SecurityEvent).filter(SecurityEvent.id == alert.event_id).first()
            incident = _incident_for_alert(db, alert, payload.analyst_fallback.strip())
            target_type, target, action_type = _target_for(alert, event)
            rationale = _recommendation_rationale(alert, event, action_type, target)

            # Keep one unresolved recommendation per alert; execution history still records every run.
            existing = db.query(AIRecommendation).filter(
                AIRecommendation.alert_id == alert.id
            ).first()
            if existing is not None:
                if existing.status == "pending" and payload.response_mode == "autonomous" and payload.auto_contain:
                    # Refresh recommendation routing from the current event instead of
                    # permanently retaining an earlier analyst-only/no-target suggestion.
                    existing.proposed_action = action_type
                    existing.target_type = target_type
                    existing.target_identifier = target
                    existing.confidence_score = confidence
                    existing.rationale = rationale
                    existing.incident_id = incident.id
                    linked_incident = db.get(Incident, existing.incident_id) if existing.incident_id else incident
                    eligible_existing = (
                        bool(existing.target_identifier)
                        and float(existing.confidence_score or 0) >= payload.confidence_threshold
                        and linked_incident is not None
                        and str(linked_incident.status or "").lower() in ACTIVE_INCIDENT_STATUSES
                    )
                    if eligible_existing:
                        try:
                            pending_action = create_response_action(
                                db=db, incident_id=linked_incident.id,
                                action_type=existing.proposed_action,
                                target_type=existing.target_type,
                                target_identifier=existing.target_identifier,
                                reason=existing.rationale, created_by=AI_ENGINE,
                                expires_at=expires,
                            )
                            existing.status = "executed"
                            existing.response_action_id = pending_action.id
                            existing.decision_by = AI_ENGINE
                            existing.decision_note = "Automatically executed under the configured confidence policy."
                            existing.decided_at = datetime.now(timezone.utc)
                            originating_execution = db.get(AIExecution, existing.execution_id)
                            if originating_execution is not None:
                                originating_execution.actions_executed = int(originating_execution.actions_executed or 0) + 1
                                original_summary = dict(originating_execution.summary or {})
                                original_actions = list(original_summary.get("executed_actions", []))
                                original_actions.append({
                                    "action_id": pending_action.id, "alert_id": alert.id,
                                    "incident_id": linked_incident.id, "action_type": pending_action.action_type,
                                    "target": pending_action.target_identifier,
                                    "confidence_score": existing.confidence_score,
                                })
                                original_summary["executed_actions"] = original_actions
                                originating_execution.summary = original_summary
                            executed.append({
                                "action_id": pending_action.id, "alert_id": alert.id,
                                "incident_id": linked_incident.id, "action_type": pending_action.action_type,
                                "target": pending_action.target_identifier,
                                "confidence_score": existing.confidence_score,
                                "expires_at": pending_action.expires_at.isoformat(),
                                "resumed_recommendation_id": existing.id,
                            })
                        except (InvalidResponseActionError, IncidentNotFoundError, TrustedTargetError) as exc:
                            existing.rationale = f"{existing.rationale} Autonomous execution was not completed: {exc}"
                            escalated += 1
                    else:
                        escalated += 1
                        if not existing.target_identifier:
                            skipped += 1
                continue
            signature = (alert.event_id, action_type, target_type, target)
            if signature in recommendation_signatures:
                continue
            recommendation_signatures.add(signature)
            rec = AIRecommendation(execution_id=execution.id, alert_id=alert.id, incident_id=incident.id,
                proposed_action=action_type, target_type=target_type, target_identifier=target,
                confidence_score=confidence, rationale=rationale, evidence=alert.evidence or {},
                status="pending")
            db.add(rec)
            db.flush()
            created_recommendations.append(rec)

            eligible = payload.auto_contain and payload.response_mode == "autonomous" and target and confidence >= payload.confidence_threshold and str(incident.status or "").lower() in ACTIVE_INCIDENT_STATUSES
            if eligible:
                try:
                    action = create_response_action(db=db, incident_id=incident.id, action_type=action_type,
                        target_type=target_type, target_identifier=target, reason=rationale,
                        created_by=AI_ENGINE, expires_at=expires)
                    rec.status = "executed"
                    rec.response_action_id = action.id
                    rec.decision_by = AI_ENGINE
                    rec.decision_note = "Automatically executed under the configured confidence policy."
                    rec.decided_at = datetime.now(timezone.utc)
                    executed.append({"action_id": action.id, "alert_id": alert.id, "incident_id": incident.id,
                        "action_type": action.action_type, "target": action.target_identifier, "confidence_score": confidence,
                        "expires_at": action.expires_at.isoformat()})
                except (InvalidResponseActionError, IncidentNotFoundError, TrustedTargetError) as exc:
                    rec.rationale += f" Response was not executed: {exc}"
                    escalated += 1
            else:
                escalated += 1
                if payload.response_mode == "autonomous" and payload.auto_contain and not target:
                    skipped += 1

        db.flush()
        execution.events_processed = detection["events_processed"]
        execution.findings_created = detection["findings_created"]
        execution.alerts_evaluated = len(alerts)
        execution.recommendations_created = len(created_recommendations)
        execution.actions_executed = len(executed)
        execution.escalated_to_analyst = escalated
        execution.summary = {"ml_alerts_seen": ml_seen, "skipped_actions": skipped, "executed_actions": executed}
        record_audit_event(db, "AI_ANALYSIS_COMPLETED", "ai_execution", execution.id, AI_ENGINE, {
            "execution_mode": payload.response_mode, "events_processed": detection["events_processed"],
            "findings_created": detection["findings_created"], "alerts_evaluated": len(alerts),
            "recommendations_created": len(created_recommendations), "actions_executed": len(executed)})
        db.commit()
        db.refresh(execution)
        return {"execution_id": execution.id, "status": "completed", **detection,
            "alerts_evaluated": len(alerts), "ml_alerts_seen": ml_seen,
            "recommendations_created": len(created_recommendations),
            "pending_approvals": sum(1 for r in created_recommendations if r.status == "pending"),
            "automated_containment_count": len(executed), "executed_actions": executed,
            "escalated_to_soc_analyst": escalated, "skipped_actions": skipped}
    except Exception as exc:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"AI playbook execution error: {exc}") from exc


@router.get("/history")
def get_ai_history(limit: int = Query(default=50, ge=1, le=200), db: Session = Depends(get_db)):
    rows = db.query(AIExecution).order_by(AIExecution.id.desc()).limit(limit).all()
    return [{"id": r.id, "execution_mode": r.execution_mode, "status": r.status,
        "events_processed": r.events_processed, "findings_created": r.findings_created,
        "alerts_evaluated": r.alerts_evaluated, "recommendations_created": r.recommendations_created,
        "actions_executed": r.actions_executed, "escalated_to_analyst": r.escalated_to_analyst,
        "detection_errors": r.detection_errors, "summary": r.summary,
        "created_at": r.created_at.isoformat() if r.created_at else None} for r in rows]


@router.get("/recommendations")
def get_ai_recommendations(status: str | None = None, limit: int = Query(default=100, ge=1, le=300), db: Session = Depends(get_db)):
    query = db.query(AIRecommendation)
    if status:
        query = query.filter(AIRecommendation.status == status)
    return [_serialize_recommendation(r) for r in query.order_by(AIRecommendation.id.desc()).limit(limit).all()]


@router.post("/recommendations/{recommendation_id}/approve")
def approve_ai_recommendation(recommendation_id: int, payload: RecommendationDecision, db: Session = Depends(get_db)):
    rec = db.query(AIRecommendation).filter(AIRecommendation.id == recommendation_id).first()
    if rec is None:
        raise HTTPException(status_code=404, detail="Recommendation not found.")
    if rec.status != "pending":
        raise HTTPException(status_code=409, detail=f"Recommendation is already {rec.status}.")
    now = datetime.now(timezone.utc)
    if rec.target_identifier and rec.proposed_action != "analyst_investigation":
        try:
            action = create_response_action(db=db, incident_id=rec.incident_id, action_type=rec.proposed_action,
                target_type=rec.target_type, target_identifier=rec.target_identifier,
                reason=rec.rationale, created_by=payload.analyst_identifier,
                expires_at=now + timedelta(hours=1))
            rec.response_action_id = action.id
            rec.status = "executed"
            execution = db.get(AIExecution, rec.execution_id)
            if execution is not None:
                execution.actions_executed = int(execution.actions_executed or 0) + 1
                summary = dict(execution.summary or {})
                executed_actions = list(summary.get("executed_actions", []))
                executed_actions.append({
                    "action_id": action.id,
                    "alert_id": rec.alert_id,
                    "incident_id": rec.incident_id,
                    "action_type": action.action_type,
                    "target": action.target_identifier,
                    "confidence_score": rec.confidence_score,
                    "approved_by": payload.analyst_identifier,
                })
                summary["executed_actions"] = executed_actions
                execution.summary = summary
        except (InvalidResponseActionError, IncidentNotFoundError, TrustedTargetError) as exc:
            db.rollback()
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    else:
        rec.status = "approved"
        db.add(IncidentActivity(incident_id=rec.incident_id, action="note_added",
            analyst_identifier=payload.analyst_identifier, note=f"AI recommendation approved for investigation: {payload.note}"))
    rec.decision_by = payload.analyst_identifier
    rec.decision_note = payload.note
    rec.decided_at = now
    record_audit_event(db, "AI_RECOMMENDATION_APPROVED", "ai_recommendation", rec.id, payload.analyst_identifier,
        {"alert_id": rec.alert_id, "proposed_action": rec.proposed_action, "response_action_id": rec.response_action_id, "note": payload.note})
    db.commit()
    db.refresh(rec)
    return _serialize_recommendation(rec)


@router.post("/recommendations/{recommendation_id}/reject")
def reject_ai_recommendation(recommendation_id: int, payload: RecommendationDecision, db: Session = Depends(get_db)):
    rec = db.query(AIRecommendation).filter(AIRecommendation.id == recommendation_id).first()
    if rec is None:
        raise HTTPException(status_code=404, detail="Recommendation not found.")
    if rec.status != "pending":
        raise HTTPException(status_code=409, detail=f"Recommendation is already {rec.status}.")
    rec.status = "rejected"
    rec.decision_by = payload.analyst_identifier
    rec.decision_note = payload.note
    rec.decided_at = datetime.now(timezone.utc)
    if rec.incident_id:
        db.add(IncidentActivity(incident_id=rec.incident_id, action="note_added",
            analyst_identifier=payload.analyst_identifier, note=f"AI recommendation rejected: {payload.note}"))
    record_audit_event(db, "AI_RECOMMENDATION_REJECTED", "ai_recommendation", rec.id, payload.analyst_identifier,
        {"alert_id": rec.alert_id, "proposed_action": rec.proposed_action, "note": payload.note})
    db.commit()
    db.refresh(rec)
    return _serialize_recommendation(rec)
