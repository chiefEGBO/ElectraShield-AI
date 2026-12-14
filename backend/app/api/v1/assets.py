from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from backend.app.database.dependencies import get_db
from backend.app.models import InfrastructureAsset, PollingUnit
from backend.app.schemas.infrastructure_asset import (
    InfrastructureAssetCreate,
    InfrastructureAssetResponse,
)


router = APIRouter(
    prefix="/assets",
    tags=["Infrastructure Assets"],
)


@router.post(
    "/",
    response_model=InfrastructureAssetResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_asset(
    asset_data: InfrastructureAssetCreate,
    db: Session = Depends(get_db),
):

    if asset_data.polling_unit_id is not None:

        polling_unit = db.get(
            PollingUnit,
            asset_data.polling_unit_id,
        )

        if polling_unit is None:
            raise HTTPException(
                status_code=404,
                detail="Polling unit not found",
            )

    existing_asset = db.query(
        InfrastructureAsset
    ).filter(
        InfrastructureAsset.asset_code == asset_data.asset_code
    ).first()

    if existing_asset:
        raise HTTPException(
            status_code=409,
            detail="An asset with this asset code already exists",
        )

    asset = InfrastructureAsset(
        **asset_data.model_dump()
    )

    try:
        db.add(asset)
        db.commit()
        db.refresh(asset)

    except IntegrityError:
        db.rollback()

        raise HTTPException(
            status_code=409,
            detail="Asset registration failed due to a database constraint",
        )

    return asset


@router.get(
    "/",
    response_model=list[InfrastructureAssetResponse],
)
def list_assets(
    asset_type: str | None = None,
    asset_status: str | None = Query(
        default=None,
        alias="status",
    ),
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):

    query = db.query(InfrastructureAsset)

    if asset_type:
        query = query.filter(
            InfrastructureAsset.asset_type == asset_type
        )

    if asset_status:
        query = query.filter(
            InfrastructureAsset.status == asset_status
        )

    return (
        query
        .order_by(InfrastructureAsset.id.asc())
        .offset(skip)
        .limit(limit)
        .all()
    )


@router.get(
    "/{asset_id}",
    response_model=InfrastructureAssetResponse,
)
def get_asset(
    asset_id: int,
    db: Session = Depends(get_db),
):

    asset = db.get(
        InfrastructureAsset,
        asset_id,
    )

    if asset is None:
        raise HTTPException(
            status_code=404,
            detail="Infrastructure asset not found",
        )

    return asset