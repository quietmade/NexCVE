import os

import pytest
from sqlalchemy import delete, func, select, text
from sqlalchemy.orm import Session

from nexcve_api.db.base import (
    CvssMetric,
    CweClassification,
    NvdApplicability,
    NvdReference,
    Source,
    TimelineEvent,
    Vulnerability,
)
from nexcve_api.db.session import create_database_engine
from nexcve_api.ingestion.nvd import NvdAdapter
from nexcve_api.ingestion.nvd_engine import NvdEngine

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


def nvd_payload(weaknesses: list[dict], *, score: float = 7.5) -> dict:
    return {
        "resultsPerPage": 1,
        "startIndex": 0,
        "totalResults": 1,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2099-0002",
                    "published": "2099-01-01T00:00:00.000Z",
                    "lastModified": "2099-01-02T00:00:00.000Z",
                    "descriptions": [{"lang": "en", "value": "integration fixture"}],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "source": "nvd@nist.gov",
                                "type": "Primary",
                                "cvssData": {
                                    "version": "3.1",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    "baseScore": score,
                                    "baseSeverity": "HIGH",
                                },
                            }
                        ]
                    },
                    "weaknesses": weaknesses,
                }
            }
        ],
    }


def test_postgres_nvd_duplicate_cwe_classifications_are_idempotent() -> None:
    engine = create_database_engine()
    with Session(engine) as session:
        source = Source(key="postgres-nvd-cwe", name="PostgreSQL NVD CWE integration")
        vulnerability = Vulnerability(canonical_id="CVE-2099-0002")
        session.add_all([source, vulnerability])
        session.commit()

        repeated = [
            {"description": [{"lang": "en", "value": "CWE-79"}]},
            {
                "description": [
                    {"lang": "en", "value": "CWE-79"},
                    {"lang": "es", "value": "CWE-79"},
                ]
            },
        ]
        try:
            nvd = NvdEngine(session)
            first = nvd.run(NvdAdapter(nvd_payload(repeated)), source, "pg-cwe-1")
            second = nvd.run(NvdAdapter(nvd_payload(repeated)), source, "pg-cwe-1")

            assert first.status == "COMPLETED"
            assert second.unchanged_count == 1
            count = session.scalar(
                select(func.count(CweClassification.id)).where(
                    CweClassification.vulnerability_id == vulnerability.id
                )
            )
            assert count == 1

            expanded = repeated + [{"description": [{"lang": "en", "value": "CWE-89"}]}]
            third = nvd.run(NvdAdapter(nvd_payload(expanded, score=8.0)), source, "pg-cwe-2")
            assert third.status == "COMPLETED"
            identifiers = session.scalars(
                select(CweClassification.cwe_id)
                .where(CweClassification.vulnerability_id == vulnerability.id)
                .order_by(CweClassification.cwe_id)
            ).all()
            assert identifiers == ["CWE-79", "CWE-79", "CWE-89"]
        finally:
            # Historical rows share (vulnerability, CWE, source) across observations.
            # Earlier migration downgrades restore the stricter unique constraint, so
            # the fixture must not leave those rows behind.
            session.rollback()
            session.execute(
                delete(CweClassification).where(
                    CweClassification.vulnerability_id == vulnerability.id
                )
            )
            session.commit()
    engine.dispose()
