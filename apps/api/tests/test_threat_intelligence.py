import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from nexcve_api.db.base import (
    Base,
    EpssObservation,
    KevRecord,
    RawObservation,
    Source,
    Vulnerability,
)
from nexcve_api.ingestion.epss import EpssAdapter
from nexcve_api.ingestion.kev import KevAdapter
from nexcve_api.ingestion.threat_intel import ThreatIntelEngine
from nexcve_api.ingestion.types import RecordValidationError


def db_session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return Session(engine)


def kev_payload() -> dict:
    return {
        "catalogVersion": "2026.11.27",
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-1234",
                "vendorProject": "Example",
                "product": "Product",
                "vulnerabilityName": "Example issue",
                "dateAdded": "2026-01-02",
                "shortDescription": "Description",
                "requiredAction": "Patch",
                "dueDate": "2026-02-02",
                "knownRansomwareCampaignUse": "Unknown",
            }
        ],
    }


def test_kev_adapter_preserves_catalog_fields() -> None:
    record = next(KevAdapter(kev_payload()).records())

    assert record.cve_id == "CVE-2026-1234"
    assert record.payload["knownRansomwareCampaignUse"] == "Unknown"
    assert record.payload["_catalogVersion"] == "2026.11.27"


@pytest.mark.parametrize("payload", [{"vulnerabilities": [{"cveID": "bad"}]}, {"bad": True}])
def test_kev_adapter_rejects_invalid_records(payload: dict) -> None:
    with pytest.raises(RecordValidationError):
        list(KevAdapter(payload).records())


def test_epss_adapter_accepts_bounds_and_historical_date() -> None:
    records = list(
        EpssAdapter(
            "cve,epss,percentile,date\nCVE-2026-1234,0,0,2026-01-02\nCVE-2026-5678,1,1,2026-01-03\n"
        ).records()
    )

    assert records[0].payload["epss"] == "0"
    assert records[1].source_published_at.isoformat().startswith("2026-01-03")


@pytest.mark.parametrize("score", ["-0.1", "1.1", "not-a-number"])
def test_epss_adapter_rejects_invalid_probability(score: str) -> None:
    with pytest.raises(RecordValidationError):
        list(EpssAdapter(f"cve,epss\nCVE-2026-1234,{score}\n", observed_at=None).records())


def test_threat_engine_persists_keV_and_epss_provenance_and_history() -> None:
    with db_session() as db:
        kev_source = Source(key="cisa-kev", name="CISA KEV")
        epss_source = Source(key="first-epss", name="FIRST EPSS")
        vulnerability = Vulnerability(canonical_id="CVE-2026-1234")
        db.add_all([kev_source, epss_source, vulnerability])
        db.commit()

        engine = ThreatIntelEngine(db)
        engine.run(KevAdapter(kev_payload()), kev_source, "catalog-1")
        engine.run(
            EpssAdapter("cve,epss,percentile,date\nCVE-2026-1234,0.25,0.5,2026-01-02\n"),
            epss_source,
            "epss-1",
        )
        engine.run(
            EpssAdapter("cve,epss,percentile,date\nCVE-2026-1234,0.75,0.8,2026-01-02\n"),
            epss_source,
            "epss-2",
        )

        assert db.scalar(select(func.count(KevRecord.id))) == 1
        assert db.scalar(select(func.count(EpssObservation.id))) == 2
        assert db.scalar(select(func.count(RawObservation.id))) == 3
        assert (
            db.scalar(select(func.count(EpssObservation.id)).where(EpssObservation.score == 0.25))
            == 1
        )


def test_unknown_cve_is_quarantined() -> None:
    with db_session() as db:
        source = Source(key="first-epss", name="FIRST EPSS")
        db.add(source)
        db.commit()

        run = ThreatIntelEngine(db).run(
            EpssAdapter("cve,epss,date\nCVE-2026-1234,0.25,2026-01-02\n"),
            source,
        )

        assert run.rejected_count == 1
        assert db.scalar(select(func.count(EpssObservation.id))) == 0
