from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from backend.app.database.dependencies import get_db

from backend.app.schemas.offline_queue import (
    OfflineSubmissionCreate,
)

from backend.app.services.offline_queue import (
    queue_submission,
    get_queued_submissions,
    get_all_submissions,
    get_queue_statistics,
    replay_submission,
    replay_all_submissions,
    SubmissionAlreadyExistsError,
    OfflineSubmissionNotFoundError,
    InvalidSubmissionError,
)


router = APIRouter(
    prefix="/offline-queue",
    tags=["Offline Upload Queue"],
)


def serialize_submission(submission):

    return {
        "id": submission.id,
        "submission_reference": submission.submission_reference,
        "service_name": submission.service_name,
        "payload": submission.payload,
        "payload_hash": submission.payload_hash,
        "status": submission.status,
        "replay_attempts": submission.replay_attempts,
        "queued_at": submission.queued_at,
        "replayed_at": submission.replayed_at,
    }


@router.post(
    "/submissions",
    status_code=status.HTTP_201_CREATED,
)
def create_offline_submission(
    data: OfflineSubmissionCreate,
    db: Session = Depends(get_db),
):

    try:
        submission = queue_submission(
            db=db,
            submission_reference=data.submission_reference,
            service_name=data.service_name,
            payload=data.payload,
        )

        return {
            "message": "Submission successfully added to offline queue.",
            "simulation_only": True,
            "submission": serialize_submission(submission),
        }

    except SubmissionAlreadyExistsError as exc:

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        )

    except InvalidSubmissionError as exc:

        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        )


@router.get("/submissions")
def list_offline_submissions(
    limit: int = Query(default=250, ge=1, le=500),
    db: Session = Depends(get_db),
):

    submissions = get_all_submissions(db, limit=limit)

    return {
        "total_submissions": len(submissions),
        "submissions": [
            serialize_submission(submission)
            for submission in submissions
        ],
    }


@router.get("/statistics")
def offline_queue_statistics(
    db: Session = Depends(get_db),
):

    return {
        "statistics": get_queue_statistics(db),
    }


@router.post("/replay/{submission_id}")
def replay_offline_submission(
    submission_id: int,
    db: Session = Depends(get_db),
):

    try:
        submission = replay_submission(
            db=db,
            submission_id=submission_id,
        )

        return {
            "message": (
                "Submission replay successfully completed."
                if submission.status == "replayed"
                else "Submission rejected due to integrity verification failure."
            ),
            "submission": serialize_submission(submission),
        }

    except OfflineSubmissionNotFoundError as exc:

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )

    except InvalidSubmissionError as exc:

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        )


@router.post("/replay-all")
def replay_all_offline_submissions(
    db: Session = Depends(get_db),
):

    result = replay_all_submissions(db)

    return {
        "message": "Offline queue recovery completed successfully.",
        "simulation_only": True,
        "total_processed": result["total_processed"],
        "replayed": result["replayed"],
        "rejected": result["rejected"],
        "failed": result["failed"],
        "results": [
            serialize_submission(submission)
            for submission in result["results"]
        ],
    }