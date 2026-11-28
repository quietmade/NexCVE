"""preserve threat intelligence provenance.

Revision ID: 286f7b852d17
Revises: 39ca8a353914
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "286f7b852d17"
down_revision: str | Sequence[str] | None = "39ca8a353914"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("epss_observations") as batch:
        batch.add_column(sa.Column("raw_observation_id", sa.Uuid(), nullable=True))
        batch.drop_constraint("uq_epss_observation", type_="unique")
        batch.create_unique_constraint(
            "uq_epss_observation",
            ["source_id", "vulnerability_id", "score_at", "score", "percentile"],
        )
        batch.create_foreign_key(
            "fk_epss_observations_raw_observation",
            "raw_observations",
            ["raw_observation_id"],
            ["id"],
        )
    with op.batch_alter_table("kev_records") as batch:
        batch.add_column(sa.Column("observation_id", sa.Uuid(), nullable=True))
        batch.add_column(sa.Column("vulnerability_name", sa.String(length=500), nullable=True))
        batch.add_column(sa.Column("short_description", sa.Text(), nullable=True))
        batch.add_column(
            sa.Column("known_ransomware_campaign_use", sa.String(length=30), nullable=True)
        )
        batch.add_column(sa.Column("forensic_triage", sa.String(length=30), nullable=True))
        batch.add_column(sa.Column("notes", sa.Text(), nullable=True))
        batch.create_foreign_key(
            "fk_kev_records_observation", "raw_observations", ["observation_id"], ["id"]
        )
        batch.drop_constraint("uq_kev_source_vulnerability", type_="unique")
        batch.create_unique_constraint(
            "uq_kev_source_vulnerability_observation",
            ["source_id", "vulnerability_id", "observation_id"],
        )


def downgrade() -> None:
    with op.batch_alter_table("kev_records") as batch:
        batch.drop_constraint("uq_kev_source_vulnerability_observation", type_="unique")
        batch.create_unique_constraint(
            "uq_kev_source_vulnerability", ["source_id", "vulnerability_id"]
        )
        batch.drop_constraint("fk_kev_records_observation", type_="foreignkey")
        for column in (
            "notes",
            "forensic_triage",
            "known_ransomware_campaign_use",
            "short_description",
            "vulnerability_name",
            "observation_id",
        ):
            batch.drop_column(column)
    with op.batch_alter_table("epss_observations") as batch:
        batch.drop_constraint("fk_epss_observations_raw_observation", type_="foreignkey")
        batch.drop_constraint("uq_epss_observation", type_="unique")
        batch.create_unique_constraint(
            "uq_epss_observation", ["source_id", "vulnerability_id", "score_at"]
        )
        batch.drop_column("raw_observation_id")
