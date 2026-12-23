"""Create assets table with enums, owner/authorizer foreign keys, and indexes.

Revision ID: 0002_phase3_assets
Revises: 0001_phase2_auth
Create Date: 2026-12-22
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "0002_phase3_assets"
down_revision: Union[str, None] = "0001_phase2_auth"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

asset_environment_enum = sa.Enum("DEVELOPMENT", "STAGING", "PRODUCTION", name="asset_environment")
asset_type_enum = sa.Enum("WEB_APPLICATION", "API", name="asset_type")
asset_criticality_enum = sa.Enum("LOW", "MEDIUM", "HIGH", "CRITICAL", name="asset_criticality")
authorization_status_enum = sa.Enum("PENDING", "AUTHORIZED", "REVOKED", name="authorization_status")


def upgrade() -> None:
    op.create_table(
        "assets",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=150), nullable=False),
        sa.Column("target_url", sa.String(length=2048), nullable=False),
        sa.Column("normalized_host", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("environment", asset_environment_enum, nullable=False),
        sa.Column("asset_type", asset_type_enum, nullable=False),
        sa.Column("criticality", asset_criticality_enum, nullable=False),
        sa.Column("owner_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column(
            "authorization_status",
            authorization_status_enum,
            nullable=False,
            server_default="PENDING",
        ),
        sa.Column("authorization_notes", sa.Text(), nullable=True),
        sa.Column("authorized_by_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("authorized_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_assets_owner_id_users"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["authorized_by_id"],
            ["users.id"],
            name=op.f("fk_assets_authorized_by_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_assets")),
        sa.UniqueConstraint("owner_id", "target_url", name="uq_assets_owner_target_url"),
    )
    op.create_index(op.f("ix_assets_asset_type"), "assets", ["asset_type"], unique=False)
    op.create_index(op.f("ix_assets_authorization_status"), "assets", ["authorization_status"], unique=False)
    op.create_index(op.f("ix_assets_criticality"), "assets", ["criticality"], unique=False)
    op.create_index(op.f("ix_assets_environment"), "assets", ["environment"], unique=False)
    op.create_index(op.f("ix_assets_is_active"), "assets", ["is_active"], unique=False)
    op.create_index(op.f("ix_assets_name"), "assets", ["name"], unique=False)
    op.create_index(op.f("ix_assets_normalized_host"), "assets", ["normalized_host"], unique=False)
    op.create_index(op.f("ix_assets_owner_id"), "assets", ["owner_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_assets_owner_id"), table_name="assets")
    op.drop_index(op.f("ix_assets_normalized_host"), table_name="assets")
    op.drop_index(op.f("ix_assets_name"), table_name="assets")
    op.drop_index(op.f("ix_assets_is_active"), table_name="assets")
    op.drop_index(op.f("ix_assets_environment"), table_name="assets")
    op.drop_index(op.f("ix_assets_criticality"), table_name="assets")
    op.drop_index(op.f("ix_assets_authorization_status"), table_name="assets")
    op.drop_index(op.f("ix_assets_asset_type"), table_name="assets")
    op.drop_table("assets")

    bind = op.get_bind()
    sa.Enum(name="authorization_status").drop(bind, checkfirst=True)
    sa.Enum(name="asset_criticality").drop(bind, checkfirst=True)
    sa.Enum(name="asset_type").drop(bind, checkfirst=True)
    sa.Enum(name="asset_environment").drop(bind, checkfirst=True)
