import os

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

from nexcve_api.db.base import (
    CvssMetric,
    NvdApplicability,
    NvdReference,
    Source,
    TimelineEvent,
    Vulnerability,
)
from nexcve_api.db.session import create_database_engine

pytestmark = pytest.mark.skipif(
    not os.getenv("NEXCVE_POSTGRES_INTEGRATION"),
    reason="PostgreSQL integration requires NEXCVE_POSTGRES_INTEGRATION=1",
)


def test_postgres_models_jsonb_uuid_and_transaction_rollback() -> None:
    engine = create_database_engine()
    with engine.begin() as connection:
        assert connection.dialect.name == "postgresql"
        assert connection.dialect.has_table(connection, "sources")
        assert connection.dialect.has_table(connection, "quarantine_records")
        assert connection.dialect.has_table(connection, "source_sync_checkpoints")
        assert connection.dialect.has_table(connection, "kev_records")
        assert connection.dialect.has_table(connection, "epss_observations")
        assert connection.dialect.has_table(connection, "nvd_applicabilities")
        assert connection.dialect.has_table(connection, "nvd_references")

    with Session(engine) as session:
        source = Source(key="postgres-integration", name="PostgreSQL integration")
        vulnerability = Vulnerability(
            canonical_id="CVE-2099-1234",
            description="integration fixture",
        )
        session.add_all([source, vulnerability])
        session.commit()
        assert source.id is not None
        assert session.get(Vulnerability, vulnerability.id).canonical_id == "CVE-2099-1234"
        session.rollback()

        with pytest.raises(RuntimeError):
            with session.begin():
                session.execute(text("SELECT 1"))
                raise RuntimeError("rollback fixture")

        assert session.get(Source, source.id) is not None
        session.add(
            NvdApplicability(
                vulnerability_id=vulnerability.id,
                source_id=source.id,
                tree={"operator": "AND", "children": [{"negate": False}]},
            )
        )
        session.add(
            NvdReference(
                vulnerability_id=vulnerability.id,
                source_id=source.id,
                url="https://example.test/nvd",
                tags=["vendor-advisory"],
            )
        )
        session.add(
            CvssMetric(
                vulnerability_id=vulnerability.id,
                source_id=source.id,
                version="4.0",
                vector="CVSS:4.0/AV:N",
                base_score=7.5,
            )
        )
        session.add(
            TimelineEvent(
                vulnerability_id=vulnerability.id,
                source_id=source.id,
                event_key="postgres-integration:event",
                event_type="nvd_enrichment_changed",
                payload={"source": "nvd"},
            )
        )
        session.commit()
        assert session.get(Vulnerability, vulnerability.id).canonical_id == "CVE-2099-1234"
    engine.dispose()
