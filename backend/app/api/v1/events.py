from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from backend.app.database.dependencies import get_db
from backend.app.models import (
    InfrastructureAsset,
    PollingUnit,
    SecurityEvent,
)
from backend.app.schemas.security_event import (
    SecurityEventCreate,
    SecurityEventResponse,
)


router = APIRouter(
    prefix="/events",
    tags=["Security Events"],
)


@router.post(
    "/",
    response_model=SecurityEventResponse,
    status_code=status.HTTP_201_CREATED,
)
def ingest_event(
    event_data: SecurityEventCreate,
    db: Session = Depends(get_db),
):

    if event_data.asset_id is not None:

        asset = db.get(
            InfrastructureAsset,
            event_data.asset_id,
        )

        if asset is None:
            raise HTTPException(
                status_code=404,
                detail="Infrastructure asset not found",
            )

        if (
            asset.polling_unit_id is not None
            and event_data.polling_unit_id is not None
            and asset.polling_unit_id != event_data.polling_unit_id
        ):
            raise HTTPException(
                status_code=400,
                detail="Event polling unit does not match the registered asset",
            )

    if event_data.polling_unit_id is not None:

        polling_unit = db.get(
            PollingUnit,
            event_data.polling_unit_id,
        )

        if polling_unit is None:
            raise HTTPException(
                status_code=404,
                detail="Polling unit not found",
            )

    event = SecurityEvent(
        **event_data.model_dump()
    )

    try:
        db.add(event)
        db.commit()
        db.refresh(event)

    except IntegrityError:
        db.rollback()

        raise HTTPException(
            status_code=409,
            detail="Event ingestion failed due to a database constraint",
        )

    return event


@router.get(
    "/",
    response_model=list[SecurityEventResponse],
)
def list_events(
    severity: str | None = None,
    category: str | None = None,
    event_status: str | None = Query(
        default=None,
        alias="status",
    ),
    asset_id: int | None = Query(default=None, gt=0),
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):

    query = db.query(SecurityEvent)

    if severity:
        query = query.filter(
            SecurityEvent.severity == severity
        )

    if category:
        query = query.filter(
            SecurityEvent.category == category
        )

    if event_status:
        query = query.filter(
            SecurityEvent.status == event_status
        )

    if asset_id is not None:
        query = query.filter(
            SecurityEvent.asset_id == asset_id
        )

    return (
        query
        .order_by(
            SecurityEvent.occurred_at.desc(),
            SecurityEvent.id.desc(),
        )
        .offset(skip)
        .limit(limit)
        .all()
    )


@router.get(
    "/{event_id}",
    response_model=SecurityEventResponse,
)
def get_event(
    event_id: int,
    db: Session = Depends(get_db),
):

    event = db.get(
        SecurityEvent,
        event_id,
    )

    if event is None:
        raise HTTPException(
            status_code=404,
            detail="Security event not found",
        )

    return event