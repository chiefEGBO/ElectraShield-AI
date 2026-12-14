"""update response action types

Revision ID: 4b21dd2ce341
Revises: cc3676eac4dc
Create Date: 2026-12-05 17:00:58.665650
"""

from typing import Sequence, Union

from alembic import op


revision: str = "4b21dd2ce341"
down_revision: Union[str, Sequence[str], None] = "cc3676eac4dc"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.drop_constraint(
        "ck_response_action_type",
        "response_actions",
        type_="check",
    )

    op.create_check_constraint(
        "ck_response_action_type",
        "response_actions",
        """
        action_type IN (
            'block_source_ip',
            'restrict_account',
            'terminate_session',
            'rate_limit_api',
            'reject_device',
            'suspend_access',
            'flag_results_for_review',
            'activate_offline_queue',
            'activate_backup_endpoint',
            'throttle_connections'
        )
        """,
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_response_action_type",
        "response_actions",
        type_="check",
    )

    op.create_check_constraint(
        "ck_response_action_type",
        "response_actions",
        """
        action_type IN (
            'block_source_ip',
            'restrict_account',
            'terminate_session',
            'rate_limit_api',
            'reject_device',
            'suspend_access',
            'flag_results_for_review'
        )
        """,
    )