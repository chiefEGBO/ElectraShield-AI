from alembic import op
import sqlalchemy as sa

revision = "a17c4e8b2f91"
down_revision = "9c72a1d4e610"
branch_labels = None
depends_on = None


def upgrade():
    assets = sa.table(
        "infrastructure_assets",
        sa.column("asset_code", sa.String),
        sa.column("name", sa.String),
        sa.column("asset_type", sa.String),
        sa.column("description", sa.Text),
        sa.column("status", sa.String),
        sa.column("polling_unit_id", sa.Integer),
    )
    bind = op.get_bind()
    exists = bind.execute(
        sa.select(assets.c.asset_code).where(assets.c.asset_code == "SIM-IREV-001")
    ).first()
    if exists is None:
        op.bulk_insert(
            assets,
            [{
                "asset_code": "SIM-IREV-001",
                "name": "Election Results Portal",
                "asset_type": "results_viewing_portal",
                "description": "Registered election results viewing portal monitored for availability and integrity events.",
                "status": "active",
                "polling_unit_id": None,
            }],
        )


def downgrade():
    op.execute(
        sa.text("DELETE FROM infrastructure_assets WHERE asset_code = 'SIM-IREV-001'")
    )
