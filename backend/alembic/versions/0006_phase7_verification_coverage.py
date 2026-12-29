"""Add INCONCLUSIVE verification outcome and manual-fix-pending-verification fields.

Revision ID: 0006_phase7_verification_coverage
Revises: 0005_phase7_remediation
Create Date: 2026-12-29
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0006_phase7_verify_cov"
down_revision: Union[str, None] = "0005_phase7_remediation"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        # PostgreSQL enum ADD VALUE cannot always run inside a transaction block.
        with op.get_context().autocommit_block():
            op.execute(
                "ALTER TYPE rescan_verification_outcome ADD VALUE IF NOT EXISTS 'INCONCLUSIVE'"
            )

    op.add_column(
        "remediation_tasks",
        sa.Column("manual_fix_recorded_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "remediation_tasks",
        sa.Column("manual_fix_note", sa.Text(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("remediation_tasks", "manual_fix_note")
    op.drop_column("remediation_tasks", "manual_fix_recorded_at")
    # Note: PostgreSQL does not support dropping individual ENUM values without recreating the type.
