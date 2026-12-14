from __future__ import annotations

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.database.base import Base


class State(Base):
    __tablename__ = "states"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True,
    )

    name: Mapped[str] = mapped_column(
        String(100),
        unique=True,
        nullable=False,
    )

    geopolitical_zone: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    lgas: Mapped[list[LGA]] = relationship(
        back_populates="state",
    )


class LGA(Base):
    __tablename__ = "lgas"

    __table_args__ = (
        UniqueConstraint(
            "state_id",
            "name",
            name="uq_lga_state_name",
        ),
        Index("ix_lgas_state_id", "state_id"),
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True,
    )

    name: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    state_id: Mapped[int] = mapped_column(
        ForeignKey("states.id", ondelete="RESTRICT"),
        nullable=False,
    )

    state: Mapped[State] = relationship(
        back_populates="lgas",
    )

    wards: Mapped[list[Ward]] = relationship(
        back_populates="lga",
    )


class Ward(Base):
    __tablename__ = "wards"

    __table_args__ = (
        UniqueConstraint(
            "lga_id",
            "name",
            name="uq_ward_lga_name",
        ),
        Index("ix_wards_lga_id", "lga_id"),
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True,
    )

    name: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    lga_id: Mapped[int] = mapped_column(
        ForeignKey("lgas.id", ondelete="RESTRICT"),
        nullable=False,
    )

    lga: Mapped[LGA] = relationship(
        back_populates="wards",
    )

    polling_units: Mapped[list[PollingUnit]] = relationship(
        back_populates="ward",
    )


class PollingUnit(Base):
    __tablename__ = "polling_units"

    __table_args__ = (
        CheckConstraint(
            "registered_voters >= 0",
            name="ck_polling_unit_registered_voters",
        ),
        CheckConstraint(
            "distance_to_lga_hq_km >= 0",
            name="ck_polling_unit_distance",
        ),
        Index("ix_polling_units_ward_id", "ward_id"),
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True,
    )

    pu_code: Mapped[str] = mapped_column(
        String(30),
        unique=True,
        nullable=False,
    )

    ward_id: Mapped[int] = mapped_column(
        ForeignKey("wards.id", ondelete="RESTRICT"),
        nullable=False,
    )

    settlement: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    registered_voters: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    accessible_venue: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
    )

    has_grid_power: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
    )

    network_coverage: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    distance_to_lga_hq_km: Mapped[float] = mapped_column(
        Float,
        nullable=False,
    )

    ward: Mapped[Ward] = relationship(
        back_populates="polling_units",
    )