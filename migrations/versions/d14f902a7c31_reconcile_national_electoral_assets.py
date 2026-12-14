from alembic import op
import sqlalchemy as sa

revision = "d14f902a7c31"
down_revision = "c4d8f2a91b70"
branch_labels = None
depends_on = None


def _merge_and_remove_duplicates(bind, asset_type, preferred_code, canonical_values):
    rows = bind.execute(
        sa.text("SELECT id, asset_code FROM infrastructure_assets WHERE asset_type = :kind ORDER BY id"),
        {"kind": asset_type},
    ).mappings().all()
    if rows:
        canonical = next((row for row in rows if row["asset_code"] == preferred_code), rows[0])
        canonical_id = int(canonical["id"])
        for row in rows:
            duplicate_id = int(row["id"])
            if duplicate_id != canonical_id:
                bind.execute(
                    sa.text("UPDATE security_events SET asset_id=:keep WHERE asset_id=:duplicate"),
                    {"keep": canonical_id, "duplicate": duplicate_id},
                )
                bind.execute(sa.text("DELETE FROM infrastructure_assets WHERE id=:id"), {"id": duplicate_id})
        bind.execute(
            sa.text("UPDATE infrastructure_assets SET asset_code=:code, name=:name, description=:description, status=:status, polling_unit_id=NULL, asset_type=:kind WHERE id=:id"),
            {**canonical_values, "code": preferred_code, "kind": asset_type, "id": canonical_id},
        )
        return canonical_id

    result = bind.execute(
        sa.text("INSERT INTO infrastructure_assets (asset_code, name, asset_type, description, status, polling_unit_id) VALUES (:code, :name, :kind, :description, :status, NULL) RETURNING id"),
        {**canonical_values, "code": preferred_code, "kind": asset_type},
    )
    return int(result.scalar_one())


def upgrade():
    bind = op.get_bind()
    polling_units = bind.execute(sa.text("""
        SELECT pu.id AS polling_unit_id, pu.pu_code, s.id AS state_id
        FROM polling_units pu
        JOIN wards w ON w.id = pu.ward_id
        JOIN lgas l ON l.id = w.lga_id
        JOIN states s ON s.id = l.state_id
        ORDER BY s.id, pu.id
    """)).mappings().all()
    states = bind.execute(sa.text("SELECT id FROM states ORDER BY id")).scalars().all()
    if len(polling_units) != 900 or len(states) != 20:
        raise RuntimeError(
            f"Inventory reconciliation expected 900 polling units across 20 states; found {len(polling_units)} polling units and {len(states)} states. No asset records were changed."
        )

    # Remove shared/orphan BVAS records before creating canonical PU codes.
    orphan_ids = bind.execute(sa.text(
        "SELECT id FROM infrastructure_assets WHERE asset_type='bvas_device' AND "
        "(polling_unit_id IS NULL OR polling_unit_id NOT IN (SELECT id FROM polling_units))"
    )).scalars().all()
    for asset_id in orphan_ids:
        bind.execute(sa.text("UPDATE security_events SET asset_id=NULL WHERE asset_id=:id"), {"id": int(asset_id)})
        bind.execute(sa.text("DELETE FROM infrastructure_assets WHERE id=:id"), {"id": int(asset_id)})

    # Keep exactly one BVAS endpoint per polling unit. Prefer the PU-specific code.
    by_pu = {}
    for row in polling_units:
        by_pu.setdefault(int(row["polling_unit_id"]), row)
    existing_bvas = bind.execute(sa.text("SELECT id, asset_code, polling_unit_id FROM infrastructure_assets WHERE asset_type='bvas_device' ORDER BY id")).mappings().all()
    grouped = {}
    for asset in existing_bvas:
        if asset["polling_unit_id"] is not None and int(asset["polling_unit_id"]) in by_pu:
            grouped.setdefault(int(asset["polling_unit_id"]), []).append(asset)

    # Free all canonical codes first so a misplaced legacy code cannot collide
    # with the correct polling-unit asset while records are being reconciled.
    bind.execute(sa.text(
        "UPDATE infrastructure_assets SET asset_code='RECONCILE-BVAS-' || id "
        "WHERE asset_type='bvas_device'"
    ))

    for pu_id, pu in by_pu.items():
        candidates = grouped.get(pu_id, [])
        preferred = f"SIM-BVAS-PU-{pu_id:04d}"
        if candidates:
            keep = next((a for a in candidates if a["asset_code"] == preferred), candidates[0])
            keep_id = int(keep["id"])
            for duplicate in candidates:
                if int(duplicate["id"]) != keep_id:
                    bind.execute(sa.text("UPDATE security_events SET asset_id=:keep WHERE asset_id=:duplicate"), {"keep": keep_id, "duplicate": int(duplicate["id"])})
                    bind.execute(sa.text("DELETE FROM infrastructure_assets WHERE id=:id"), {"id": int(duplicate["id"])})
            bind.execute(sa.text("UPDATE infrastructure_assets SET asset_code=:code, name=:name, description=:description, polling_unit_id=:pu WHERE id=:id"), {
                "code": preferred, "name": f"BVAS Device - {pu['pu_code']}",
                "description": "BVAS endpoint registered to the polling unit for connectivity and device-health monitoring.",
                "pu": pu_id, "id": keep_id,
            })
        else:
            bind.execute(sa.text("INSERT INTO infrastructure_assets (asset_code, name, asset_type, description, status, polling_unit_id) VALUES (:code, :name, 'bvas_device', :description, 'unknown', :pu)"), {
                "code": preferred, "name": f"BVAS Device - {pu['pu_code']}",
                "description": "BVAS endpoint registered to the polling unit for connectivity and device-health monitoring.", "pu": pu_id,
            })

    # Generate varied but stable operational health across each state's 45 units.
    rows_by_state = {}
    for row in polling_units:
        rows_by_state.setdefault(int(row["state_id"]), []).append(row)
    for state_id, state_rows in rows_by_state.items():
        if len(state_rows) != 45:
            raise RuntimeError(f"State {state_id} has {len(state_rows)} polling units; expected 45.")
        online = 28 + (state_id % 4)
        offline = 5 + ((state_id * 2) % 3)
        unavailable = 5 + ((state_id * 5) % 3)
        unknown = 45 - online - offline - unavailable
        statuses = (
            ["active"] * online
            + ["inactive"] * offline
            + (["maintenance"] * ((unavailable + 1) // 2))
            + (["compromised"] * (unavailable // 2))
            + ["unknown"] * unknown
        )
        for row, status in zip(state_rows, statuses):
            bind.execute(sa.text("UPDATE infrastructure_assets SET status=:status WHERE asset_type='bvas_device' AND polling_unit_id=:pu"), {"status": status, "pu": int(row["polling_unit_id"])})

    _merge_and_remove_duplicates(
        bind, "results_viewing_portal", "SIM-IREV-001",
        {"name": "National INEC IReV Results Viewing Portal",
         "description": "Single national results-viewing portal monitored for availability and integrity events.",
         "status": "active"},
    )
    _merge_and_remove_duplicates(
        bind, "voter_database", "SIM-VDB-001",
        {"name": "National Voter Registration Database",
         "description": "National voter registration database monitored for access, availability and integrity events.",
         "status": "active"},
    )

    totals = bind.execute(sa.text("""
        SELECT
          COUNT(*) AS total,
          SUM(CASE WHEN asset_type='bvas_device' THEN 1 ELSE 0 END) AS bvas,
          SUM(CASE WHEN asset_type='results_viewing_portal' THEN 1 ELSE 0 END) AS portals,
          SUM(CASE WHEN asset_type='voter_database' THEN 1 ELSE 0 END) AS voter_dbs
        FROM infrastructure_assets
    """)).mappings().one()
    if int(totals["total"] or 0) != 902 or int(totals["bvas"] or 0) != 900 or int(totals["portals"] or 0) != 1 or int(totals["voter_dbs"] or 0) != 1:
        raise RuntimeError(f"Asset reconciliation validation failed: {dict(totals)}")


def downgrade():
    # Data reconciliation is intentionally irreversible: prior duplicate records and
    # their inconsistent statuses cannot be reconstructed safely.
    pass
