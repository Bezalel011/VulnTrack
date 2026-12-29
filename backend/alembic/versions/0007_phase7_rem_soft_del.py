"""Add soft-delete deleted_at column to remediation_tasks.

Revision ID: 0007_phase7_rem_soft_del
Revises: 0006_phase7_verify_cov
Create Date: 2026-12-29
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0007_phase7_rem_soft_del"
down_revision: Union[str, None] = "0006_phase7_verify_cov"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "remediation_tasks",
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        op.f("ix_remediation_tasks_deleted_at"),
        "remediation_tasks",
        ["deleted_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_remediation_tasks_deleted_at"), table_name="remediation_tasks")
    op.drop_column("remediation_tasks", "deleted_at")
