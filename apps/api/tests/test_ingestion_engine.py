from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session
from test_cve_adapter import valid_record

from nexcve_api.db.base import (
    Assertion,
    Base,
    NormalizedRevision,
    QuarantineRecord,
    RawObservation,
    Source,
    SourceSyncCheckpoint,
    Vulnerability,
)
from nexcve_api.ingestion.cve_list_v5 import CveListV5Adapter
from nexcve_api.ingestion.engine import RUN_COMPLETED, RUN_PARTIAL, IngestionEngine
from nexcve_api.ingestion.retry import RetryPolicy, with_retries
from nexcve_api.ingestion.types import TransientAdapterError


def session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return Session(engine)


def test_unchanged_record_is_idempotent() -> None:
    with session() as db:
        source = Source(key="cve-list-v5", name="CVE List V5")
        db.add(source)
        db.commit()
        adapter = CveListV5Adapter([valid_record()])

        first = IngestionEngine(db).run(adapter, source)
        second = IngestionEngine(db).run(CveListV5Adapter([valid_record()]), source)

        assert first.status == RUN_COMPLETED
        assert second.status == RUN_COMPLETED
        assert second.unchanged_count == 1
        assert db.scalar(select(func.count(RawObservation.id))) == 1
        assert db.scalar(select(func.count(Vulnerability.id))) == 1
        assert db.scalar(select(func.count(NormalizedRevision.id))) == 1


def test_changed_record_preserves_new_observation_and_revision() -> None:
    with session() as db:
        source = Source(key="cve-list-v5", name="CVE List V5")
        db.add(source)
        db.commit()
        first_payload = valid_record()
        second_payload = valid_record()
        second_payload["containers"]["cna"]["descriptions"][0]["value"] = "Changed"

        IngestionEngine(db).run(CveListV5Adapter([first_payload]), source)
        result = IngestionEngine(db).run(CveListV5Adapter([second_payload]), source)

        assert result.accepted_count == 1
        assert db.scalar(select(func.count(RawObservation.id))) == 2
        assert db.scalar(select(func.count(Assertion.id))) >= 2
        assert db.scalar(select(func.count(NormalizedRevision.id))) == 2


def test_invalid_record_is_quarantined_and_run_is_partial() -> None:
    with session() as db:
        source = Source(key="cve-list-v5", name="CVE List V5")
        db.add(source)
        db.commit()

        result = IngestionEngine(db).run(
            CveListV5Adapter([valid_record(), {"unexpected": "shape"}]), source
        )

        quarantine = db.scalars(select(QuarantineRecord)).all()
        assert result.status == RUN_PARTIAL
        assert result.accepted_count == 1
        assert result.rejected_count == 1
        assert len(quarantine) == 1
        assert "cveMetadata" in quarantine[0].reason


def test_transient_failures_retry_with_a_bound() -> None:
    attempts = 0
    sleeps: list[float] = []

    def operation() -> str:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise TransientAdapterError("temporary source failure")
        return "ok"

    assert with_retries(operation, RetryPolicy(max_attempts=3), sleeps.append) == "ok"
    assert attempts == 3
    assert sleeps == [0.25, 0.5]


def test_completed_revision_advances_checkpoint() -> None:
    with session() as db:
        source = Source(key="cve-list-v5", name="CVE List V5")
        db.add(source)
        db.commit()

        IngestionEngine(db).run(
            CveListV5Adapter([valid_record()]), source, source_revision="abc123"
        )

        checkpoint = db.scalar(select(SourceSyncCheckpoint))
        assert checkpoint is not None
        assert checkpoint.processed_revision == "abc123"
        assert checkpoint.processing_status == "SUCCESS"
