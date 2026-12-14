from alembic import op
import sqlalchemy as sa

revision = "c4d8f2a91b70"
down_revision = "a17c4e8b2f91"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    asset_codes = sa.table(
        "infrastructure_assets",
        sa.column("asset_code", sa.String),
        sa.column("name", sa.String),
        sa.column("asset_type", sa.String),
        sa.column("description", sa.Text),
        sa.column("status", sa.String),
        sa.column("polling_unit_id", sa.Integer),
    )

    polling_units = bind.execute(sa.text("""
        SELECT pu.id AS polling_unit_id, pu.pu_code, s.id AS state_id, s.name AS state_name
        FROM polling_units pu
        JOIN wards w ON w.id = pu.ward_id
        JOIN lgas l ON l.id = w.lga_id
        JOIN states s ON s.id = l.state_id
        ORDER BY s.id, pu.id
    """)).mappings().all()

    grouped = {}
    for row in polling_units:
        grouped.setdefault(int(row["state_id"]), {"name": row["state_name"], "units": []})["units"].append(row)

    existing_codes = {
        row[0]
        for row in bind.execute(sa.text("SELECT asset_code FROM infrastructure_assets")).all()
    }

    bvas_rows = []
    portal_rows = []
    portal_statuses = [
        "active", "active", "inactive", "active", "maintenance",
        "active", "compromised", "active", "unknown", "active",
        "inactive", "active", "maintenance", "active", "active",
        "compromised", "active", "inactive", "active", "unknown",
    ]

    for state_index, (state_id, state_data) in enumerate(sorted(grouped.items())):
        units = state_data["units"]
        for position, unit in enumerate(units):
            slot = (position * 17 + state_id * 7) % 45
            if slot < 30:
                asset_status = "active"
            elif slot < 36:
                asset_status = "inactive"
            elif slot < 41:
                asset_status = "maintenance"
            elif slot < 44:
                asset_status = "compromised"
            else:
                asset_status = "unknown"

            asset_code = f"SIM-BVAS-PU-{int(unit['polling_unit_id']):04d}"
            if asset_code not in existing_codes:
                bvas_rows.append({
                    "asset_code": asset_code,
                    "name": f"BVAS Device - {unit['pu_code']}",
                    "asset_type": "bvas_device",
                    "description": "BVAS endpoint registered to the polling unit for connectivity and device-health monitoring.",
                    "status": asset_status,
                    "polling_unit_id": int(unit["polling_unit_id"]),
                })
                existing_codes.add(asset_code)

        if units:
            portal_code = f"SIM-IREV-NG-{state_id:02d}"
            if portal_code not in existing_codes:
                portal_rows.append({
                    "asset_code": portal_code,
                    "name": f"Election Results Portal - {state_data['name']}",
                    "asset_type": "results_viewing_portal",
                    "description": "State-linked results viewing portal endpoint monitored for availability and integrity events.",
                    "status": portal_statuses[state_index % len(portal_statuses)],
                    "polling_unit_id": int(units[0]["polling_unit_id"]),
                })
                existing_codes.add(portal_code)

    if bvas_rows:
        op.bulk_insert(asset_codes, bvas_rows)
    if portal_rows:
        op.bulk_insert(asset_codes, portal_rows)


def downgrade():
    op.execute(sa.text("""
        DELETE FROM infrastructure_assets
        WHERE asset_code LIKE 'SIM-BVAS-PU-%'
           OR asset_code LIKE 'SIM-IREV-NG-%'
    """))
