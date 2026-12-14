import pytest

from sqlalchemy import func

from backend.app.database.connection import SessionLocal
from backend.app.models import State, LGA, Ward, PollingUnit


@pytest.fixture
def db():
    """Provide a database session for read-only tests."""

    session = SessionLocal()

    try:
        yield session
    finally:
        session.close()


def test_states_count(db):
    assert db.query(State).count() == 20


def test_lgas_count(db):
    assert db.query(LGA).count() == 60


def test_wards_count(db):
    assert db.query(Ward).count() == 180


def test_polling_units_count(db):
    assert db.query(PollingUnit).count() == 900


def test_unique_state_names(db):
    total = db.query(State).count()

    unique = db.query(
        func.count(func.distinct(State.name))
    ).scalar()

    assert total == unique


def test_unique_polling_unit_codes(db):
    total = db.query(PollingUnit).count()

    unique = db.query(
        func.count(func.distinct(PollingUnit.pu_code))
    ).scalar()

    assert total == unique


def test_lgas_have_valid_states(db):
    invalid = (
        db.query(LGA)
        .outerjoin(State, LGA.state_id == State.id)
        .filter(State.id.is_(None))
        .count()
    )

    assert invalid == 0


def test_wards_have_valid_lgas(db):
    invalid = (
        db.query(Ward)
        .outerjoin(LGA, Ward.lga_id == LGA.id)
        .filter(LGA.id.is_(None))
        .count()
    )

    assert invalid == 0


def test_polling_units_have_valid_wards(db):
    invalid = (
        db.query(PollingUnit)
        .outerjoin(Ward, PollingUnit.ward_id == Ward.id)
        .filter(Ward.id.is_(None))
        .count()
    )

    assert invalid == 0


def test_registered_voters_are_nonnegative(db):
    invalid = (
        db.query(PollingUnit)
        .filter(PollingUnit.registered_voters < 0)
        .count()
    )

    assert invalid == 0


def test_polling_unit_distances_are_nonnegative(db):
    invalid = (
        db.query(PollingUnit)
        .filter(PollingUnit.distance_to_lga_hq_km < 0)
        .count()
    )

    assert invalid == 0


def test_valid_settlement_types(db):
    invalid = (
        db.query(PollingUnit)
        .filter(
            ~PollingUnit.settlement.in_(["urban", "rural"])
        )
        .count()
    )

    assert invalid == 0


def test_valid_network_coverage(db):
    invalid = (
        db.query(PollingUnit)
        .filter(
            ~PollingUnit.network_coverage.in_(
                ["2G", "3G", "4G", "none"]
            )
        )
        .count()
    )

    assert invalid == 0