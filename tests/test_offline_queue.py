import uuid

import pytest

from backend.app.database.connection import SessionLocal

from backend.app.models.offline_queue import OfflineQueue

from backend.app.services.offline_queue import (
    calculate_payload_hash,
    queue_submission,
    get_queued_submissions,
    get_queue_statistics,
    replay_submission,
    replay_all_submissions,
    SubmissionAlreadyExistsError,
    OfflineSubmissionNotFoundError,
    InvalidSubmissionError,
)


@pytest.fixture
def db():

    session = SessionLocal()

    yield session

    session.rollback()
    session.close()


@pytest.fixture
def reference():

    return f"TEST-OFFLINE-{uuid.uuid4().hex[:12]}"


def cleanup_submission(db, submission_reference):

    try:
        db.query(OfflineQueue).filter(
            OfflineQueue.submission_reference == submission_reference
        ).delete(synchronize_session=False)

        db.commit()

    except Exception:
        db.rollback()
        raise


def test_calculate_payload_hash():

    payload = {
        "polling_unit": "PU-001",
        "registered_voters": 500,
        "accredited_voters": 350,
        "results": {
            "candidate_a": 200,
            "candidate_b": 140,
        },
    }

    first_hash = calculate_payload_hash(payload)
    second_hash = calculate_payload_hash(payload)

    assert len(first_hash) == 64
    assert first_hash == second_hash


def test_payload_hash_is_order_independent():

    payload_one = {
        "candidate_a": 200,
        "candidate_b": 140,
    }

    payload_two = {
        "candidate_b": 140,
        "candidate_a": 200,
    }

    assert calculate_payload_hash(payload_one) == calculate_payload_hash(
        payload_two
    )


def test_queue_submission(db, reference):

    try:
        payload = {
            "polling_unit": "PU-001",
            "candidate_a": 200,
            "candidate_b": 140,
        }

        submission = queue_submission(
            db=db,
            submission_reference=reference,
            service_name="result_upload",
            payload=payload,
        )

        assert submission.id is not None
        assert submission.submission_reference == reference
        assert submission.service_name == "result_upload"
        assert submission.status == "queued"
        assert submission.replay_attempts == 0
        assert submission.payload_hash == calculate_payload_hash(payload)
        assert submission.replayed_at is None

    finally:
        cleanup_submission(db, reference)


def test_reject_duplicate_submission(db, reference):

    try:
        payload = {
            "polling_unit": "PU-002",
            "candidate_a": 150,
        }

        queue_submission(
            db=db,
            submission_reference=reference,
            service_name="result_upload",
            payload=payload,
        )

        with pytest.raises(SubmissionAlreadyExistsError):

            queue_submission(
                db=db,
                submission_reference=reference,
                service_name="result_upload",
                payload=payload,
            )

    finally:
        cleanup_submission(db, reference)


@pytest.mark.parametrize(
    "submission_reference,service_name,payload",
    [
        ("", "result_upload", {"candidate_a": 100}),
        ("PU-INVALID", "", {"candidate_a": 100}),
        ("PU-INVALID", "result_upload", {}),
        ("PU-INVALID", "result_upload", None),
        ("PU-INVALID", "result_upload", "invalid"),
    ],
)
def test_reject_invalid_submission(
    db,
    submission_reference,
    service_name,
    payload,
):

    with pytest.raises(InvalidSubmissionError):

        queue_submission(
            db=db,
            submission_reference=submission_reference,
            service_name=service_name,
            payload=payload,
        )


def test_get_queued_submissions(db, reference):

    try:
        queue_submission(
            db=db,
            submission_reference=reference,
            service_name="result_upload",
            payload={"candidate_a": 100},
        )

        queued = get_queued_submissions(db)

        references = [
            submission.submission_reference
            for submission in queued
        ]

        assert reference in references

    finally:
        cleanup_submission(db, reference)


def test_get_queue_statistics(db, reference):

    try:
        before = get_queue_statistics(db)

        queue_submission(
            db=db,
            submission_reference=reference,
            service_name="result_upload",
            payload={"candidate_a": 100},
        )

        after = get_queue_statistics(db)

        assert after["total_submissions"] == (
            before["total_submissions"] + 1
        )

        assert after["queued"] == before["queued"] + 1
        assert after["replayed"] == before["replayed"]
        assert after["rejected"] == before["rejected"]

    finally:
        cleanup_submission(db, reference)


def test_replay_submission_successfully(db, reference):

    try:
        submission = queue_submission(
            db=db,
            submission_reference=reference,
            service_name="result_upload",
            payload={
                "polling_unit": "PU-003",
                "candidate_a": 200,
            },
        )

        result = replay_submission(
            db=db,
            submission_id=submission.id,
        )

        assert result.status == "replayed"
        assert result.replay_attempts == 1
        assert result.replayed_at is not None

    finally:
        cleanup_submission(db, reference)


def test_reject_tampered_submission(db, reference):

    try:
        submission = queue_submission(
            db=db,
            submission_reference=reference,
            service_name="result_upload",
            payload={
                "polling_unit": "PU-004",
                "candidate_a": 200,
            },
        )

        submission.payload = {
            "polling_unit": "PU-004",
            "candidate_a": 999,
        }

        db.commit()

        result = replay_submission(
            db=db,
            submission_id=submission.id,
        )

        assert result.status == "rejected"
        assert result.replay_attempts == 1
        assert result.replayed_at is None

    finally:
        cleanup_submission(db, reference)


def test_reject_replay_of_already_replayed_submission(db, reference):

    try:
        submission = queue_submission(
            db=db,
            submission_reference=reference,
            service_name="result_upload",
            payload={"candidate_a": 100},
        )

        replay_submission(
            db=db,
            submission_id=submission.id,
        )

        with pytest.raises(InvalidSubmissionError):

            replay_submission(
                db=db,
                submission_id=submission.id,
            )

    finally:
        cleanup_submission(db, reference)


def test_reject_nonexistent_submission(db):

    with pytest.raises(OfflineSubmissionNotFoundError):

        replay_submission(
            db=db,
            submission_id=999999999,
        )


def test_replay_all_submissions(db):

    references = [
        f"TEST-OFFLINE-{uuid.uuid4().hex[:12]}"
        for _ in range(2)
    ]

    try:
        for index, reference in enumerate(references):

            queue_submission(
                db=db,
                submission_reference=reference,
                service_name="result_upload",
                payload={
                    "polling_unit": f"PU-{index + 10}",
                    "candidate_a": 100 + index,
                },
            )

        result = replay_all_submissions(db)

        assert result["simulation_only"] is True
        assert result["total_processed"] >= 2
        assert result["replayed"] >= 2
        assert result["rejected"] == 0
        assert result["failed"] == 0

    finally:
        for reference in references:
            cleanup_submission(db, reference)