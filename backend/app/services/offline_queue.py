import hashlib
import json

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from backend.app.models.offline_queue import OfflineQueue
from backend.app.audit.logger import record_audit_event


class OfflineQueueError(Exception):
    pass


class SubmissionAlreadyExistsError(OfflineQueueError):
    pass


class OfflineSubmissionNotFoundError(OfflineQueueError):
    pass


class InvalidSubmissionError(OfflineQueueError):
    pass


def calculate_payload_hash(payload: dict) -> str:
    """
    Generate a deterministic SHA-256 hash for a submission payload.
    """

    serialized_payload = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )

    return hashlib.sha256(
        serialized_payload.encode("utf-8")
    ).hexdigest()


def queue_submission(
    db: Session,
    submission_reference: str,
    service_name: str,
    payload: dict,
) -> OfflineQueue:
    """
    Store a synthetic submission in the offline queue.
    """

    if not submission_reference or not submission_reference.strip():
        raise InvalidSubmissionError(
            "Submission reference is required."
        )

    if not service_name or not service_name.strip():
        raise InvalidSubmissionError(
            "Service name is required."
        )

    if not isinstance(payload, dict) or not payload:
        raise InvalidSubmissionError(
            "A non-empty submission payload is required."
        )

    existing_submission = (
        db.query(OfflineQueue)
        .filter(
            OfflineQueue.submission_reference == submission_reference
        )
        .first()
    )

    if existing_submission:
        raise SubmissionAlreadyExistsError(
            "A submission with this reference already exists."
        )

    payload_hash = calculate_payload_hash(payload)

    submission = OfflineQueue(
        submission_reference=submission_reference.strip(),
        service_name=service_name.strip(),
        payload=payload,
        payload_hash=payload_hash,
        status="queued",
        replay_attempts=0,
    )

    try:
        db.add(submission)
        db.flush()
        record_audit_event(
            db, "OFFLINE_SUBMISSION_QUEUED", "offline_submission", submission.id,
            "offline-queue-service",
            {"submission_reference": submission.submission_reference, "service_name": submission.service_name, "payload_hash": submission.payload_hash},
        )
        db.commit()
        db.refresh(submission)

        return submission

    except Exception:
        db.rollback()
        raise


def get_queued_submissions(
    db: Session,
) -> list[OfflineQueue]:
    """
    Retrieve submissions currently waiting in the offline queue.
    """

    return (
        db.query(OfflineQueue)
        .filter(OfflineQueue.status == "queued")
        .order_by(OfflineQueue.queued_at.asc())
        .all()
    )


def get_all_submissions(db: Session, limit: int = 250) -> list[OfflineQueue]:
    return (
        db.query(OfflineQueue)
        .order_by(OfflineQueue.queued_at.desc(), OfflineQueue.id.desc())
        .limit(max(1, min(int(limit), 500)))
        .all()
    )


def get_queue_statistics(
    db: Session,
) -> dict:
    """
    Return offline queue statistics.
    """

    total = db.query(OfflineQueue).count()

    queued = (
        db.query(OfflineQueue)
        .filter(OfflineQueue.status == "queued")
        .count()
    )

    replayed = (
        db.query(OfflineQueue)
        .filter(OfflineQueue.status == "replayed")
        .count()
    )

    rejected = (
        db.query(OfflineQueue)
        .filter(OfflineQueue.status == "rejected")
        .count()
    )

    return {
        "total_submissions": total,
        "queued": queued,
        "replayed": replayed,
        "rejected": rejected,
    }


def replay_submission(
    db: Session,
    submission_id: int,
) -> OfflineQueue:
    """
    Simulate replaying one queued submission after service recovery.

    No actual network transmission occurs.
    """

    submission = (
        db.query(OfflineQueue)
        .filter(OfflineQueue.id == submission_id)
        .with_for_update()
        .first()
    )

    if submission is None:
        raise OfflineSubmissionNotFoundError(
            "Offline submission not found."
        )

    if submission.status != "queued":
        raise InvalidSubmissionError(
            "Only queued submissions can be replayed."
        )

    try:
        submission.replay_attempts += 1

        current_hash = calculate_payload_hash(
            submission.payload
        )

        if current_hash != submission.payload_hash:

            submission.status = "rejected"
            record_audit_event(
                db, "OFFLINE_SUBMISSION_REJECTED", "offline_submission", submission.id,
                "offline-queue-service",
                {"submission_reference": submission.submission_reference, "reason": "Payload hash mismatch", "replay_attempts": submission.replay_attempts},
            )
            db.commit()
            db.refresh(submission)

            return submission

        submission.status = "replayed"
        submission.replayed_at = datetime.now(timezone.utc)
        record_audit_event(
            db, "OFFLINE_SUBMISSION_REPLAYED", "offline_submission", submission.id,
            "offline-queue-service",
            {"submission_reference": submission.submission_reference, "payload_hash": submission.payload_hash, "replay_attempts": submission.replay_attempts},
        )
        db.commit()
        db.refresh(submission)

        return submission

    except Exception:
        db.rollback()
        raise


def replay_all_submissions(
    db: Session,
) -> dict:
    """
    Simulate recovery and replay all currently queued submissions.
    """

    queued_submissions = get_queued_submissions(db)

    replayed = 0
    rejected = 0
    failed = 0

    results = []

    for submission in queued_submissions:

        try:
            result = replay_submission(
                db=db,
                submission_id=submission.id,
            )

            results.append(result)

            if result.status == "replayed":
                replayed += 1

            elif result.status == "rejected":
                rejected += 1

        except Exception:
            failed += 1

    return {
        "simulation_only": True,
        "total_processed": len(queued_submissions),
        "replayed": replayed,
        "rejected": rejected,
        "failed": failed,
        "results": results,
    }