"""add NVD enrichment provenance."""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy import Text
from sqlalchemy.dialects import postgresql

revision: str = "4043255b0b3d"
down_revision: str | Sequence[str] | None = "286f7b852d17"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    json_type = sa.JSON().with_variant(postgresql.JSONB(astext_type=Text()), "postgresql")
    op.create_table(
        "nvd_applicabilities",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("vulnerability_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("raw_observation_id", sa.Uuid(), nullable=True),
        sa.Column("configuration_id", sa.String(length=255), nullable=True),
        sa.Column("match_criteria_id", sa.String(length=255), nullable=True),
        sa.Column("cpe_name", sa.String(length=2048), nullable=True),
        sa.Column("vulnerable", sa.Boolean(), nullable=True),
        sa.Column("version_start_including", sa.String(length=255), nullable=True),
        sa.Column("version_start_excluding", sa.String(length=255), nullable=True),
        sa.Column("version_end_including", sa.String(length=255), nullable=True),
        sa.Column("version_end_excluding", sa.String(length=255), nullable=True),
        sa.Column("tree", json_type, nullable=False),
        sa.ForeignKeyConstraint(["raw_observation_id"], ["raw_observations.id"]),
        sa.ForeignKeyConstraint(["source_id"], ["sources.id"]),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_nvd_applicabilities_criteria", "nvd_applicabilities", ["match_criteria_id"])
    op.create_index(
        "ix_nvd_applicabilities_vulnerability", "nvd_applicabilities", ["vulnerability_id"]
    )
    op.create_table(
        "nvd_references",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("vulnerability_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("raw_observation_id", sa.Uuid(), nullable=True),
        sa.Column("url", sa.String(length=2048), nullable=False),
        sa.Column("source_name", sa.String(length=255), nullable=True),
        sa.Column("tags", json_type, nullable=True),
        sa.ForeignKeyConstraint(["raw_observation_id"], ["raw_observations.id"]),
        sa.ForeignKeyConstraint(["source_id"], ["sources.id"]),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_nvd_references_vulnerability", "nvd_references", ["vulnerability_id"])
    with op.batch_alter_table("cvss_metrics") as batch:
        batch.add_column(sa.Column("raw_observation_id", sa.Uuid(), nullable=True))
        batch.add_column(sa.Column("exploitability_score", sa.Numeric(5, 2), nullable=True))
        batch.add_column(sa.Column("impact_score", sa.Numeric(5, 2), nullable=True))
        batch.add_column(sa.Column("metric_type", sa.String(50), nullable=True))
        batch.add_column(sa.Column("assessment_source", sa.String(255), nullable=True))
        batch.create_foreign_key(
            "fk_cvss_metrics_raw_observation", "raw_observations", ["raw_observation_id"], ["id"]
        )
    with op.batch_alter_table("cwe_classifications") as batch:
        batch.add_column(sa.Column("raw_observation_id", sa.Uuid(), nullable=True))
        batch.add_column(sa.Column("language", sa.String(20), nullable=True))
        batch.add_column(sa.Column("description", sa.Text(), nullable=True))
        batch.drop_constraint("uq_vulnerability_cwe_source", type_="unique")
        batch.create_unique_constraint(
            "uq_vulnerability_cwe_source_observation",
            ["vulnerability_id", "cwe_id", "source_id", "raw_observation_id"],
        )
        batch.create_foreign_key(
            "fk_cwe_classifications_raw_observation",
            "raw_observations",
            ["raw_observation_id"],
            ["id"],
        )


def downgrade() -> None:
    with op.batch_alter_table("cwe_classifications") as batch:
        batch.drop_constraint("fk_cwe_classifications_raw_observation", type_="foreignkey")
        batch.drop_constraint("uq_vulnerability_cwe_source_observation", type_="unique")
        batch.create_unique_constraint(
            "uq_vulnerability_cwe_source", ["vulnerability_id", "cwe_id", "source_id"]
        )
        batch.drop_column("description")
        batch.drop_column("language")
        batch.drop_column("raw_observation_id")
    with op.batch_alter_table("cvss_metrics") as batch:
        batch.drop_constraint("fk_cvss_metrics_raw_observation", type_="foreignkey")
        for column in (
            "assessment_source",
            "metric_type",
            "impact_score",
            "exploitability_score",
            "raw_observation_id",
        ):
            batch.drop_column(column)
    op.drop_index("ix_nvd_references_vulnerability", table_name="nvd_references")
    op.drop_table("nvd_references")
    op.drop_index("ix_nvd_applicabilities_vulnerability", table_name="nvd_applicabilities")
    op.drop_index("ix_nvd_applicabilities_criteria", table_name="nvd_applicabilities")
    op.drop_table("nvd_applicabilities")
