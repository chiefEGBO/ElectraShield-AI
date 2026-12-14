from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.app.database.dependencies import get_db
from backend.app.models.geography import LGA, PollingUnit, State, Ward
from backend.app.models.infrastructure_asset import InfrastructureAsset
from backend.app.models.security_event import SecurityEvent

router = APIRouter(prefix="/geography", tags=["Geography"])


@router.get("/statistics", summary="Get Electoral Geography Statistics")
def get_geography_statistics(db: Session = Depends(get_db)):
    states_count = db.query(func.count(State.id)).scalar() or 0
    lgas_count = db.query(func.count(LGA.id)).scalar() or 0
    wards_count = db.query(func.count(Ward.id)).scalar() or 0
    polling_units_count = db.query(func.count(PollingUnit.id)).scalar() or 0

    return {
        "states": int(states_count),
        "lgas": int(lgas_count),
        "wards": int(wards_count),
        "polling_units": int(polling_units_count),
        "total_electoral_units": int(
            states_count + lgas_count + wards_count + polling_units_count
        ),
    }


@router.get(
    "/states-coverage",
    summary="Get State-by-State Electoral Geography and Asset Operational Status",
)
def get_states_coverage(db: Session = Depends(get_db)):
    states = db.query(State).order_by(State.name.asc()).all()
    units = (
        db.query(PollingUnit.id, State.id)
        .join(Ward, PollingUnit.ward_id == Ward.id)
        .join(LGA, Ward.lga_id == LGA.id)
        .join(State, LGA.state_id == State.id)
        .order_by(State.id, PollingUnit.id)
        .all()
    )
    state_units: dict[int, list[int]] = {int(state.id): [] for state in states}
    state_for_unit: dict[int, int] = {}
    for polling_unit_id, state_id in units:
        state_id = int(state_id)
        polling_unit_id = int(polling_unit_id)
        state_units.setdefault(state_id, []).append(polling_unit_id)
        state_for_unit[polling_unit_id] = state_id

    assets = db.query(InfrastructureAsset).all()
    bvas_by_state: dict[int, dict[int, InfrastructureAsset]] = {
        int(state.id): {} for state in states
    }
    national_portal = next(
        (a for a in sorted(assets, key=lambda item: item.id)
         if a.asset_type == "results_viewing_portal" and a.polling_unit_id is None),
        None,
    )
    for asset in assets:
        if asset.asset_type != "bvas_device" or asset.polling_unit_id is None:
            continue
        state_id = state_for_unit.get(int(asset.polling_unit_id))
        if state_id is None:
            continue
        current = bvas_by_state[state_id].get(int(asset.polling_unit_id))
        is_canonical = str(asset.asset_code).startswith("SIM-BVAS-PU-")
        current_is_canonical = current is not None and str(current.asset_code).startswith("SIM-BVAS-PU-")
        if current is None or (is_canonical and not current_is_canonical) or (is_canonical == current_is_canonical and asset.id < current.id):
            bvas_by_state[state_id][int(asset.polling_unit_id)] = asset

    rows = []
    for state in states:
        state_id = int(state.id)
        pu_ids = state_units.get(state_id, [])
        counts = {"active": 0, "inactive": 0, "unavailable": 0, "unknown": 0}
        registered = bvas_by_state.get(state_id, {})
        for pu_id in pu_ids:
            asset = registered.get(pu_id)
            if asset is None:
                counts["unknown"] += 1
                continue
            value = str(asset.status or "unknown").strip().lower()
            if value == "active":
                counts["active"] += 1
            elif value == "inactive":
                counts["inactive"] += 1
            elif value in {"maintenance", "compromised"}:
                counts["unavailable"] += 1
            else:
                counts["unknown"] += 1

        lga_count = db.query(func.count(LGA.id)).filter(LGA.state_id == state_id).scalar() or 0
        ward_count = (
            db.query(func.count(Ward.id))
            .join(LGA, Ward.lga_id == LGA.id)
            .filter(LGA.state_id == state_id)
            .scalar() or 0
        )
        rows.append({
            "state_id": state_id,
            "state": state.name,
            "state_code": f"NG-{state_id:02d}",
            "lgas": int(lga_count),
            "wards": int(ward_count),
            "polling_units": len(pu_ids),
            "bvas_online": counts["active"],
            "bvas_offline": counts["inactive"],
            "bvas_unavailable": counts["unavailable"],
            "bvas_unknown": counts["unknown"],
        })
    portal_status = str(national_portal.status or "unknown").title() if national_portal else "Not Registered"
    return {
        "total_states": len(rows),
        "items": rows,
        "national_irev_portal": {
            "asset_code": national_portal.asset_code if national_portal else None,
            "status": portal_status,
        },
    }
