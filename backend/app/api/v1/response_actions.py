from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from backend.app.database.dependencies import get_db

from backend.app.schemas.response_action import (
    ResponseActionCreateRequest,
    ResponseActionOverrideRequest,
    ResponseActionResponse,
)

from backend.app.services.response_actions import (
    IncidentNotFoundError,
    ResponseActionNotFoundError,
    InvalidResponseActionError,
    TrustedTargetError,
    create_response_action,
    override_response_action,
    list_response_actions,
)


router = APIRouter(
    prefix="/response-actions",
    tags=["Response Management"],
)


@router.post(
    "/",
    response_model=ResponseActionResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_action(
    payload: ResponseActionCreateRequest,
    db: Session = Depends(get_db),
):

    try:
        return create_response_action(
            db=db,
            incident_id=payload.incident_id,
            action_type=payload.action_type,
            target_type=payload.target_type,
            target_identifier=payload.target_identifier,
            reason=payload.reason,
            created_by=payload.created_by,
            expires_at=payload.expires_at,
        )

    except IncidentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )

    except TrustedTargetError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        )

    except InvalidResponseActionError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )


@router.post(
    "/{action_id}/override",
    response_model=ResponseActionResponse,
)
def override_action(
    action_id: int,
    payload: ResponseActionOverrideRequest,
    db: Session = Depends(get_db),
):

    try:
        return override_response_action(
            db=db,
            action_id=action_id,
            overridden_by=payload.overridden_by,
            override_reason=payload.override_reason,
        )

    except ResponseActionNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )

    except InvalidResponseActionError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )


@router.get(
    "/",
    response_model=list[ResponseActionResponse],
)
def get_response_actions(
    incident_id: int | None = Query(default=None, gt=0),
    db: Session = Depends(get_db),
):

    return list_response_actions(
        db=db,
        incident_id=incident_id,
    )