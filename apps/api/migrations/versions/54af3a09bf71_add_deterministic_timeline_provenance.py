"""add deterministic timeline provenance."""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy import Text
from sqlalchemy.dialects import postgresql

revision: str = "54af3a09bf71"
down_revision: str | Sequence[str] | None = "4043255b0b3d"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    json_type = sa.JSON().with_variant(postgresql.JSONB(astext_type=Text()), "postgresql")
    with op.batch_alter_table("timeline_events") as batch:
        batch.add_column(sa.Column("raw_observation_id", sa.Uuid(), nullable=True))
        batch.add_column(sa.Column("event_key", sa.String(255), nullable=True))
        batch.add_column(sa.Column("observed_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("payload", json_type, nullable=True))
        batch.create_unique_constraint("uq_timeline_event_key", ["vulnerability_id", "event_key"])
        batch.create_foreign_key(
            "fk_timeline_events_raw_observation",
            "raw_observations",
            ["raw_observation_id"],
            ["id"],
        )


def downgrade() -> None:
    with op.batch_alter_table("timeline_events") as batch:
        batch.drop_constraint("fk_timeline_events_raw_observation", type_="foreignkey")
        batch.drop_constraint("uq_timeline_event_key", type_="unique")
        batch.drop_column("payload")
        batch.drop_column("observed_at")
        batch.drop_column("event_key")
        batch.drop_column("raw_observation_id")
