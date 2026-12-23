"""Create scans and scan_alerts tables with enums, constraints, FKs, and indexes.

Revision ID: 0003_phase4_scans
Revises: 0002_phase3_assets
Create Date: 2026-12-22
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "0003_phase4_scans"
down_revision: Union[str, None] = "0002_phase3_assets"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

scan_type_enum = sa.Enum("PASSIVE", "ACTIVE", name="scan_type")
scan_status_enum = sa.Enum(
    "QUEUED",
    "RUNNING",
    "COMPLETED",
    "FAILED",
    "CANCELLED",
    "TIMED_OUT",
    name="scan_status",
)


def upgrade() -> None:
    op.create_table(
        "scans",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("asset_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("initiated_by", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("scan_type", scan_type_enum, nullable=False),
        sa.Column("status", scan_status_enum, nullable=False, server_default="QUEUED"),
        sa.Column("progress", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("celery_task_id", sa.String(length=255), nullable=True),
        sa.Column("zap_spider_id", sa.String(length=64), nullable=True),
        sa.Column("zap_ascan_id", sa.String(length=64), nullable=True),
        sa.Column("zap_context_name", sa.String(length=120), nullable=True),
        sa.Column("target_url_snapshot", sa.String(length=2048), nullable=False),
        sa.Column("alerts_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("progress >= 0 AND progress <= 100", name=op.f("ck_scans_progress_range")),
        sa.CheckConstraint("alerts_count >= 0", name=op.f("ck_scans_alerts_count_nonneg")),
        sa.ForeignKeyConstraint(
            ["asset_id"],
            ["assets.id"],
            name=op.f("fk_scans_asset_id_assets"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["initiated_by"],
            ["users.id"],
            name=op.f("fk_scans_initiated_by_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scans")),
    )
    op.create_index(op.f("ix_scans_asset_id"), "scans", ["asset_id"], unique=False)
    op.create_index(op.f("ix_scans_celery_task_id"), "scans", ["celery_task_id"], unique=False)
    op.create_index(op.f("ix_scans_initiated_by"), "scans", ["initiated_by"], unique=False)
    op.create_index(op.f("ix_scans_scan_type"), "scans", ["scan_type"], unique=False)
    op.create_index(op.f("ix_scans_status"), "scans", ["status"], unique=False)

    op.create_table(
        "scan_alerts",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("plugin_id", sa.String(length=64), nullable=True),
        sa.Column("alert_ref", sa.String(length=64), nullable=True),
        sa.Column("title", sa.String(length=500), nullable=False),
        sa.Column("url", sa.String(length=2048), nullable=True),
        sa.Column("method", sa.String(length=16), nullable=True),
        sa.Column("param", sa.String(length=255), nullable=True),
        sa.Column("risk", sa.String(length=32), nullable=True),
        sa.Column("confidence", sa.String(length=32), nullable=True),
        sa.Column("cwe_id", sa.String(length=32), nullable=True),
        sa.Column("wasc_id", sa.String(length=32), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("evidence", sa.Text(), nullable=True),
        sa.Column("solution", sa.Text(), nullable=True),
        sa.Column("reference", sa.Text(), nullable=True),
        sa.Column("raw_payload", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            name=op.f("fk_scan_alerts_scan_id_scans"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scan_alerts")),
    )
    op.create_index(op.f("ix_scan_alerts_plugin_id"), "scan_alerts", ["plugin_id"], unique=False)
    op.create_index(op.f("ix_scan_alerts_risk"), "scan_alerts", ["risk"], unique=False)
    op.create_index(op.f("ix_scan_alerts_scan_id"), "scan_alerts", ["scan_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_scan_alerts_scan_id"), table_name="scan_alerts")
    op.drop_index(op.f("ix_scan_alerts_risk"), table_name="scan_alerts")
    op.drop_index(op.f("ix_scan_alerts_plugin_id"), table_name="scan_alerts")
    op.drop_table("scan_alerts")

    op.drop_index(op.f("ix_scans_status"), table_name="scans")
    op.drop_index(op.f("ix_scans_scan_type"), table_name="scans")
    op.drop_index(op.f("ix_scans_initiated_by"), table_name="scans")
    op.drop_index(op.f("ix_scans_celery_task_id"), table_name="scans")
    op.drop_index(op.f("ix_scans_asset_id"), table_name="scans")
    op.drop_table("scans")

    bind = op.get_bind()
    sa.Enum(name="scan_status").drop(bind, checkfirst=True)
    sa.Enum(name="scan_type").drop(bind, checkfirst=True)
