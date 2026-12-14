from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select, desc
from sqlalchemy.orm import Session

from backend.app.database.dependencies import get_db
from backend.app.models.audit_log import AuditLog
from backend.app.audit.verification import verify_audit_chain
from backend.app.audit.logger import record_audit_event


router = APIRouter(
    prefix="/audit",
    tags=["Audit Trail"],
)


@router.get("/logs")
def get_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    """
    Retrieve audit records with pagination.
    """

    try:
        records = db.scalars(
            select(AuditLog)
            .order_by(desc(AuditLog.id))
            .offset(offset)
            .limit(limit)
        ).all()

        total = db.query(AuditLog).count()

        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "records": [
                {
                    "id": record.id,
                    "event_type": record.event_type,
                    "entity_type": record.entity_type,
                    "entity_id": record.entity_id,
                    "actor": record.actor,
                    "details": record.details,
                    "previous_hash": record.previous_hash,
                    "record_hash": record.record_hash,
                    "created_at": (
                        record.created_at.isoformat()
                        if record.created_at else None
                    ),
                }
                for record in records
            ],
        }

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve audit records.",
        ) from exc


@router.post("/verify")
def verify_audit_integrity(
    db: Session = Depends(get_db),
):
    """
    Verify the integrity of the complete audit hash chain.
    """

    try:
        initial_result = verify_audit_chain(db)
        if initial_result.get("valid"):
            record_audit_event(
                db,
                event_type="AUDIT_CHAIN_VERIFIED",
                entity_type="audit_chain",
                entity_id="full-chain",
                actor="SOC Analyst",
                details={
                    "valid_before_verification_record": True,
                    "records_checked_before": initial_result.get("total_records", 0),
                },
            )
            db.commit()
            final_result = verify_audit_chain(db)
            final_result["verification_recorded"] = True
            final_result["message"] = "Audit chain verified. This verification was also recorded in the audit trail."
            return final_result
        return {**initial_result, "verification_recorded": False}

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Audit integrity verification failed.",
        ) from exc