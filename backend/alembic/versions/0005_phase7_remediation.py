"""Create remediation_tasks, comments, history, and verifications tables.

Revision ID: 0005_phase7_remediation
Revises: 0004_phase5_vulnerabilities
Create Date: 2026-12-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0005_phase7_remediation"
down_revision: Union[str, None] = "0004_phase5_vulnerabilities"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

remediation_status_enum = sa.Enum(
    "OPEN", "IN_PROGRESS", "RESOLVED", "ACCEPTED_RISK", name="remediation_status"
)
remediation_priority_enum = sa.Enum(
    "CRITICAL", "HIGH", "MEDIUM", "LOW", name="remediation_priority"
)
rescan_verification_outcome_enum = sa.Enum(
    "PENDING",
    "PASSED",
    "FAILED",
    "SCAN_FAILED",
    "CANCELLED",
    name="rescan_verification_outcome",
)


def upgrade() -> None:
    op.create_table(
        "remediation_tasks",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("vulnerability_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("status", remediation_status_enum, nullable=False, server_default="OPEN"),
        sa.Column("priority", remediation_priority_enum, nullable=False, server_default="MEDIUM"),
        sa.Column("assigned_to_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("assigned_by_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("created_by_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("due_date", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("accepted_risk_reason", sa.Text(), nullable=True),
        sa.Column("latest_verification_outcome", rescan_verification_outcome_enum, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["assigned_by_id"],
            ["users.id"],
            name=op.f("fk_remediation_tasks_assigned_by_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["assigned_to_id"],
            ["users.id"],
            name=op.f("fk_remediation_tasks_assigned_to_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_id"],
            ["users.id"],
            name=op.f("fk_remediation_tasks_created_by_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"],
            ["vulnerabilities.id"],
            name=op.f("fk_remediation_tasks_vulnerability_id_vulnerabilities"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_remediation_tasks")),
    )
    op.create_index(op.f("ix_remediation_tasks_assigned_to_id"), "remediation_tasks", ["assigned_to_id"], unique=False)
    op.create_index(op.f("ix_remediation_tasks_created_by_id"), "remediation_tasks", ["created_by_id"], unique=False)
    op.create_index(op.f("ix_remediation_tasks_due_date"), "remediation_tasks", ["due_date"], unique=False)
    op.create_index(op.f("ix_remediation_tasks_latest_verification_outcome"), "remediation_tasks", ["latest_verification_outcome"], unique=False)
    op.create_index(op.f("ix_remediation_tasks_priority"), "remediation_tasks", ["priority"], unique=False)
    op.create_index(op.f("ix_remediation_tasks_status"), "remediation_tasks", ["status"], unique=False)
    op.create_index(op.f("ix_remediation_tasks_vulnerability_id"), "remediation_tasks", ["vulnerability_id"], unique=False)

    op.create_table(
        "remediation_comments",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("remediation_task_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("author_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("comment", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["author_id"],
            ["users.id"],
            name=op.f("fk_remediation_comments_author_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["remediation_task_id"],
            ["remediation_tasks.id"],
            name=op.f("fk_remediation_comments_remediation_task_id_remediation_tasks"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_remediation_comments")),
    )
    op.create_index(op.f("ix_remediation_comments_remediation_task_id"), "remediation_comments", ["remediation_task_id"], unique=False)

    op.create_table(
        "remediation_history",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("remediation_task_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("changed_by_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("event_type", sa.String(length=40), nullable=False),
        sa.Column("previous_status", remediation_status_enum, nullable=True),
        sa.Column("new_status", remediation_status_enum, nullable=True),
        sa.Column("change_reason", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["changed_by_id"],
            ["users.id"],
            name=op.f("fk_remediation_history_changed_by_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["remediation_task_id"],
            ["remediation_tasks.id"],
            name=op.f("fk_remediation_history_remediation_task_id_remediation_tasks"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_remediation_history")),
    )
    op.create_index(op.f("ix_remediation_history_event_type"), "remediation_history", ["event_type"], unique=False)
    op.create_index(op.f("ix_remediation_history_remediation_task_id"), "remediation_history", ["remediation_task_id"], unique=False)

    op.create_table(
        "remediation_verifications",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("remediation_task_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("initiated_by_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column(
            "outcome",
            rescan_verification_outcome_enum,
            nullable=False,
            server_default="PENDING",
        ),
        sa.Column("explanation", sa.Text(), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["initiated_by_id"],
            ["users.id"],
            name=op.f("fk_remediation_verifications_initiated_by_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["remediation_task_id"],
            ["remediation_tasks.id"],
            name=op.f("fk_remediation_verifications_remediation_task_id_remediation_tasks"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            name=op.f("fk_remediation_verifications_scan_id_scans"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_remediation_verifications")),
    )
    op.create_index(op.f("ix_remediation_verifications_outcome"), "remediation_verifications", ["outcome"], unique=False)
    op.create_index(op.f("ix_remediation_verifications_remediation_task_id"), "remediation_verifications", ["remediation_task_id"], unique=False)
    op.create_index(op.f("ix_remediation_verifications_scan_id"), "remediation_verifications", ["scan_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_remediation_verifications_scan_id"), table_name="remediation_verifications")
    op.drop_index(op.f("ix_remediation_verifications_remediation_task_id"), table_name="remediation_verifications")
    op.drop_index(op.f("ix_remediation_verifications_outcome"), table_name="remediation_verifications")
    op.drop_table("remediation_verifications")

    op.drop_index(op.f("ix_remediation_history_remediation_task_id"), table_name="remediation_history")
    op.drop_index(op.f("ix_remediation_history_event_type"), table_name="remediation_history")
    op.drop_table("remediation_history")

    op.drop_index(op.f("ix_remediation_comments_remediation_task_id"), table_name="remediation_comments")
    op.drop_table("remediation_comments")

    op.drop_index(op.f("ix_remediation_tasks_vulnerability_id"), table_name="remediation_tasks")
    op.drop_index(op.f("ix_remediation_tasks_status"), table_name="remediation_tasks")
    op.drop_index(op.f("ix_remediation_tasks_priority"), table_name="remediation_tasks")
    op.drop_index(op.f("ix_remediation_tasks_latest_verification_outcome"), table_name="remediation_tasks")
    op.drop_index(op.f("ix_remediation_tasks_due_date"), table_name="remediation_tasks")
    op.drop_index(op.f("ix_remediation_tasks_created_by_id"), table_name="remediation_tasks")
    op.drop_index(op.f("ix_remediation_tasks_assigned_to_id"), table_name="remediation_tasks")
    op.drop_table("remediation_tasks")

    bind = op.get_bind()
    sa.Enum(name="rescan_verification_outcome").drop(bind, checkfirst=True)
    sa.Enum(name="remediation_priority").drop(bind, checkfirst=True)
    sa.Enum(name="remediation_status").drop(bind, checkfirst=True)
