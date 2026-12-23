"""Create vulnerabilities, detections, verification history, and CVSS assessment tables.

Revision ID: 0004_phase5_vulnerabilities
Revises: 0003_phase4_scans
Create Date: 2026-12-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "0004_phase5_vulnerabilities"
down_revision: Union[str, None] = "0003_phase4_scans"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

vulnerability_category_enum = sa.Enum(
    "SQL_INJECTION",
    "XSS",
    "SECURITY_MISCONFIGURATION",
    "MISSING_SECURITY_HEADERS",
    "INFORMATION_DISCLOSURE",
    "AUTHENTICATION",
    "OTHER",
    name="vulnerability_category",
)
vulnerability_severity_enum = sa.Enum(
    "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", name="vulnerability_severity"
)
scanner_confidence_enum = sa.Enum(
    "USER_CONFIRMED",
    "HIGH",
    "MEDIUM",
    "LOW",
    "FALSE_POSITIVE",
    "UNKNOWN",
    name="scanner_confidence",
)
verification_status_enum = sa.Enum(
    "UNVERIFIED",
    "CONFIRMED",
    "FALSE_POSITIVE",
    "ACCEPTED_RISK",
    name="verification_status",
)
assessment_source_enum = sa.Enum("SCANNER", "MANUAL", name="assessment_source")
risk_priority_enum = sa.Enum("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", name="risk_priority")


def upgrade() -> None:
    op.create_table(
        "vulnerabilities",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("asset_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("title", sa.String(length=500), nullable=False),
        sa.Column("category", vulnerability_category_enum, nullable=False, server_default="OTHER"),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("affected_url", sa.String(length=2048), nullable=False),
        sa.Column("normalized_endpoint", sa.String(length=2048), nullable=False),
        sa.Column("http_method", sa.String(length=16), nullable=True),
        sa.Column("parameter", sa.String(length=255), nullable=True),
        sa.Column("zap_plugin_id", sa.String(length=64), nullable=True),
        sa.Column("cwe_id", sa.String(length=32), nullable=True),
        sa.Column("wasc_id", sa.String(length=32), nullable=True),
        sa.Column("severity", vulnerability_severity_enum, nullable=False),
        sa.Column("original_risk", sa.String(length=32), nullable=True),
        sa.Column("confidence", scanner_confidence_enum, nullable=False, server_default="UNKNOWN"),
        sa.Column("original_confidence", sa.String(length=32), nullable=True),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        sa.Column("cvss_vector", sa.String(length=128), nullable=True),
        sa.Column("cvss_source", assessment_source_enum, nullable=True),
        sa.Column("exploitability_info", sa.Text(), nullable=True),
        sa.Column("business_impact", sa.Text(), nullable=True),
        sa.Column("priority", risk_priority_enum, nullable=False, server_default="INFO"),
        sa.Column("priority_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("priority_explanation", sa.Text(), nullable=True),
        sa.Column("evidence", sa.Text(), nullable=True),
        sa.Column("remediation", sa.Text(), nullable=True),
        sa.Column("reference_links", sa.JSON(), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column(
            "verification_status",
            verification_status_enum,
            nullable=False,
            server_default="UNVERIFIED",
        ),
        sa.Column("verified_by_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verification_notes", sa.Text(), nullable=True),
        sa.Column("first_detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "cvss_score IS NULL OR (cvss_score >= 0.0 AND cvss_score <= 10.0)",
            name=op.f("ck_vulnerabilities_cvss_score_range"),
        ),
        sa.CheckConstraint(
            "priority_score >= 0 AND priority_score <= 100",
            name=op.f("ck_vulnerabilities_priority_score_range"),
        ),
        sa.ForeignKeyConstraint(
            ["asset_id"],
            ["assets.id"],
            name=op.f("fk_vulnerabilities_asset_id_assets"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["verified_by_id"],
            ["users.id"],
            name=op.f("fk_vulnerabilities_verified_by_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_vulnerabilities")),
    )
    op.create_index(op.f("ix_vulnerabilities_asset_id"), "vulnerabilities", ["asset_id"], unique=False)
    op.create_index(op.f("ix_vulnerabilities_category"), "vulnerabilities", ["category"], unique=False)
    op.create_index(op.f("ix_vulnerabilities_confidence"), "vulnerabilities", ["confidence"], unique=False)
    op.create_index(op.f("ix_vulnerabilities_fingerprint"), "vulnerabilities", ["fingerprint"], unique=True)
    op.create_index(op.f("ix_vulnerabilities_normalized_endpoint"), "vulnerabilities", ["normalized_endpoint"], unique=False)
    op.create_index(op.f("ix_vulnerabilities_priority"), "vulnerabilities", ["priority"], unique=False)
    op.create_index(op.f("ix_vulnerabilities_severity"), "vulnerabilities", ["severity"], unique=False)
    op.create_index(op.f("ix_vulnerabilities_verification_status"), "vulnerabilities", ["verification_status"], unique=False)
    op.create_index(op.f("ix_vulnerabilities_zap_plugin_id"), "vulnerabilities", ["zap_plugin_id"], unique=False)

    op.create_table(
        "vulnerability_detections",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("vulnerability_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_alert_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("alert_snapshot", sa.JSON(), nullable=True),
        sa.ForeignKeyConstraint(
            ["scan_alert_id"],
            ["scan_alerts.id"],
            name=op.f("fk_vulnerability_detections_scan_alert_id_scan_alerts"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            name=op.f("fk_vulnerability_detections_scan_id_scans"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"],
            ["vulnerabilities.id"],
            name=op.f("fk_vulnerability_detections_vulnerability_id_vulnerabilities"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_vulnerability_detections")),
        sa.UniqueConstraint(
            "vulnerability_id",
            "scan_id",
            "scan_alert_id",
            name="uq_vuln_det_vuln_scan_alert",
        ),
    )
    op.create_index(op.f("ix_vulnerability_detections_scan_alert_id"), "vulnerability_detections", ["scan_alert_id"], unique=False)
    op.create_index(op.f("ix_vulnerability_detections_scan_id"), "vulnerability_detections", ["scan_id"], unique=False)
    op.create_index(op.f("ix_vulnerability_detections_vulnerability_id"), "vulnerability_detections", ["vulnerability_id"], unique=False)

    op.create_table(
        "vulnerability_verification_history",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("vulnerability_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("previous_status", verification_status_enum, nullable=True),
        sa.Column("new_status", verification_status_enum, nullable=False),
        sa.Column("changed_by_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["changed_by_id"],
            ["users.id"],
            name=op.f("fk_vulnerability_verification_history_changed_by_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"],
            ["vulnerabilities.id"],
            name=op.f("fk_vulnerability_verification_history_vulnerability_id_vulnerabilities"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_vulnerability_verification_history")),
    )
    op.create_index(op.f("ix_vulnerability_verification_history_vulnerability_id"), "vulnerability_verification_history", ["vulnerability_id"], unique=False)

    op.create_table(
        "vulnerability_assessments",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("vulnerability_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("source", assessment_source_enum, nullable=False),
        sa.Column("cvss_score", sa.Float(), nullable=False),
        sa.Column("cvss_vector", sa.String(length=128), nullable=True),
        sa.Column("cvss_version", sa.String(length=16), nullable=True),
        sa.Column("exploitability_notes", sa.Text(), nullable=True),
        sa.Column("business_impact_notes", sa.Text(), nullable=True),
        sa.Column("justification", sa.Text(), nullable=True),
        sa.Column("assessed_by_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("assessed_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "cvss_score >= 0.0 AND cvss_score <= 10.0",
            name=op.f("ck_vulnerability_assessments_assessment_cvss_range"),
        ),
        sa.ForeignKeyConstraint(
            ["assessed_by_id"],
            ["users.id"],
            name=op.f("fk_vulnerability_assessments_assessed_by_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"],
            ["vulnerabilities.id"],
            name=op.f("fk_vulnerability_assessments_vulnerability_id_vulnerabilities"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_vulnerability_assessments")),
    )
    op.create_index(op.f("ix_vulnerability_assessments_source"), "vulnerability_assessments", ["source"], unique=False)
    op.create_index(op.f("ix_vulnerability_assessments_vulnerability_id"), "vulnerability_assessments", ["vulnerability_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_vulnerability_assessments_vulnerability_id"), table_name="vulnerability_assessments")
    op.drop_index(op.f("ix_vulnerability_assessments_source"), table_name="vulnerability_assessments")
    op.drop_table("vulnerability_assessments")

    op.drop_index(op.f("ix_vulnerability_verification_history_vulnerability_id"), table_name="vulnerability_verification_history")
    op.drop_table("vulnerability_verification_history")

    op.drop_index(op.f("ix_vulnerability_detections_vulnerability_id"), table_name="vulnerability_detections")
    op.drop_index(op.f("ix_vulnerability_detections_scan_id"), table_name="vulnerability_detections")
    op.drop_index(op.f("ix_vulnerability_detections_scan_alert_id"), table_name="vulnerability_detections")
    op.drop_table("vulnerability_detections")

    op.drop_index(op.f("ix_vulnerabilities_zap_plugin_id"), table_name="vulnerabilities")
    op.drop_index(op.f("ix_vulnerabilities_verification_status"), table_name="vulnerabilities")
    op.drop_index(op.f("ix_vulnerabilities_severity"), table_name="vulnerabilities")
    op.drop_index(op.f("ix_vulnerabilities_priority"), table_name="vulnerabilities")
    op.drop_index(op.f("ix_vulnerabilities_normalized_endpoint"), table_name="vulnerabilities")
    op.drop_index(op.f("ix_vulnerabilities_fingerprint"), table_name="vulnerabilities")
    op.drop_index(op.f("ix_vulnerabilities_confidence"), table_name="vulnerabilities")
    op.drop_index(op.f("ix_vulnerabilities_category"), table_name="vulnerabilities")
    op.drop_index(op.f("ix_vulnerabilities_asset_id"), table_name="vulnerabilities")
    op.drop_table("vulnerabilities")

    bind = op.get_bind()
    sa.Enum(name="risk_priority").drop(bind, checkfirst=True)
    sa.Enum(name="assessment_source").drop(bind, checkfirst=True)
    sa.Enum(name="verification_status").drop(bind, checkfirst=True)
    sa.Enum(name="scanner_confidence").drop(bind, checkfirst=True)
    sa.Enum(name="vulnerability_severity").drop(bind, checkfirst=True)
    sa.Enum(name="vulnerability_category").drop(bind, checkfirst=True)
