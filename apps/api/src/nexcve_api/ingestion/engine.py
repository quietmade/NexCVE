from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from nexcve_api.db.base import (
    Assertion,
    AssertionVersion,
    IngestionRun,
    NormalizedRevision,
    ParserVersion,
    QuarantineRecord,
    RawObservation,
    RevisionAssertion,
    Source,
    SourceSyncCheckpoint,
    Vulnerability,
)
from nexcve_api.ingestion.cve_list_v5 import CveListV5Adapter
from nexcve_api.ingestion.normalization import normalized_fields
from nexcve_api.ingestion.types import InvalidSourceRecord, SourceRecord
from nexcve_api.timeline import TimelineRecorder

RUN_PENDING = "PENDING"
RUNNING = "RUNNING"
RUN_COMPLETED = "COMPLETED"
RUN_PARTIAL = "PARTIAL"
RUN_FAILED = "FAILED"


class IngestionEngine:
    def __init__(self, session: Session, max_attempts: int = 3):
        self.session = session
        self.max_attempts = max_attempts

    def run(
        self,
        adapter: CveListV5Adapter,
        source: Source,
        source_revision: str | None = None,
    ) -> IngestionRun:
        parser = self._parser_version(adapter)
        run = IngestionRun(
            source=source,
            parser_version=parser,
            status=RUN_PENDING,
            max_attempts=self.max_attempts,
        )
        self.session.add(run)
        self.session.flush()
        run.status = RUNNING

        try:
            for record in adapter.records_with_errors():
                if isinstance(record, InvalidSourceRecord):
                    self.quarantine(
                        run,
                        parser,
                        record.payload,
                        record.reason,
                        record.source_record_key,
                        raw_payload=record.raw_payload,
                    )
                    continue
                self._process_record(run, parser, record)
            run.status = RUN_PARTIAL if run.rejected_count else RUN_COMPLETED
            run.completed_at = datetime.now().astimezone()
            self.session.commit()
            if source_revision:
                checkpoint = self._checkpoint(source)
                checkpoint.source_revision = source_revision
                checkpoint.acquired_revision = source_revision
                checkpoint.last_run_id = run.id
                if run.status == RUN_COMPLETED:
                    checkpoint.processed_revision = source_revision
                    checkpoint.acquisition_status = "SUCCESS"
                    checkpoint.processing_status = "SUCCESS"
                    checkpoint.last_error = None
                else:
                    checkpoint.processing_status = run.status
                    checkpoint.last_error = f"run ended {run.status}"
                self.session.commit()
        except Exception as exc:
            self.session.rollback()
            run = self.session.get(IngestionRun, run.id)
            if run is None:
                raise
            run.status = RUN_FAILED
            run.error_class = type(exc).__name__
            run.error_message = str(exc)
            run.completed_at = datetime.now().astimezone()
            self.session.add(run)
            self.session.commit()
            raise
        return run

    def _parser_version(self, adapter: CveListV5Adapter) -> ParserVersion:
        parser = self.session.scalar(
            select(ParserVersion).where(
                ParserVersion.name == adapter.parser_name,
                ParserVersion.version == adapter.parser_version,
            )
        )
        if parser is None:
            parser = ParserVersion(name=adapter.parser_name, version=adapter.parser_version)
            self.session.add(parser)
            self.session.flush()
        return parser

    def _process_record(
        self, run: IngestionRun, parser: ParserVersion, record: SourceRecord
    ) -> None:
        run.processed_count += 1
        checksum = CveListV5Adapter.checksum(record.payload)
        existing = self.session.scalar(
            select(RawObservation).where(
                RawObservation.source_id == run.source_id,
                RawObservation.source_record_key == record.source_record_key,
                RawObservation.content_sha256 == checksum,
            )
        )
        if existing is not None:
            run.unchanged_count += 1
            return

        observation = RawObservation(
            source_id=run.source_id,
            ingestion_run_id=run.id,
            source_record_key=record.source_record_key,
            source_published_at=record.source_published_at,
            source_updated_at=record.source_updated_at,
            response_status=200,
            content_sha256=checksum,
            payload=record.payload,
            evidence_uri=record.source_reference,
        )
        self.session.add(observation)
        vulnerability = self.session.scalar(
            select(Vulnerability).where(Vulnerability.canonical_id == record.cve_id)
        )
        if vulnerability is None:
            vulnerability = Vulnerability(canonical_id=record.cve_id)
            self.session.add(vulnerability)
            self.session.flush()
        assertion = Assertion(
            source_id=run.source_id,
            observation=observation,
            vulnerability=vulnerability,
            target_type="vulnerability",
            target_id=vulnerability.id,
            target_field="source_record",
            scope="field",
            assertion_key=f"{record.cve_id}:source_record",
            status="reported",
        )
        self.session.add(assertion)
        self.session.flush()
        version_number = len(assertion.versions) + 1
        assertion_version = AssertionVersion(
            assertion=assertion,
            version_number=version_number,
            value=record.payload,
            source_effective_at=record.source_updated_at or record.source_published_at,
            status="reported",
        )
        self.session.add(assertion_version)
        self.session.flush()
        revision_number = (
            self.session.scalar(
                select(NormalizedRevision.revision_number)
                .where(NormalizedRevision.vulnerability_id == vulnerability.id)
                .order_by(NormalizedRevision.revision_number.desc())
                .limit(1)
            )
            or 0
        ) + 1
        revision = NormalizedRevision(
            vulnerability=vulnerability,
            revision_number=revision_number,
            parser_version=parser,
            snapshot={
                "cve_id": record.cve_id,
                "source_record_key": record.source_record_key,
                "source_reference": record.source_reference,
            },
        )
        self.session.add(revision)
        self.session.flush()
        self.session.add(RevisionAssertion(revision=revision, assertion_version=assertion_version))
        for field, value in normalized_fields(record.payload):
            field_assertion = Assertion(
                source_id=run.source_id,
                observation=observation,
                vulnerability=vulnerability,
                target_type="vulnerability",
                target_id=vulnerability.id,
                target_field=field,
                scope="field",
                assertion_key=f"{record.cve_id}:{field}",
                status="reported",
            )
            self.session.add(field_assertion)
            self.session.flush()
            self.session.add(
                AssertionVersion(
                    assertion=field_assertion,
                    version_number=1,
                    value=value,
                    source_effective_at=record.source_updated_at or record.source_published_at,
                    status="reported",
                )
            )
        run.accepted_count += 1
        TimelineRecorder(self.session).record(
            vulnerability.id,
            "source_record_changed",
            f"{run.source_id}:{record.source_record_key}:{checksum}",
            source_id=run.source_id,
            raw_observation_id=observation.id,
            event_at=record.source_updated_at or record.source_published_at,
            evidence_uri=record.source_reference,
            payload={"source_record_key": record.source_record_key},
        )

    def _checkpoint(self, source: Source) -> SourceSyncCheckpoint:
        checkpoint = self.session.scalar(
            select(SourceSyncCheckpoint).where(SourceSyncCheckpoint.source_id == source.id)
        )
        if checkpoint is None:
            checkpoint = SourceSyncCheckpoint(source_id=source.id)
            self.session.add(checkpoint)
            self.session.flush()
        return checkpoint

    def quarantine(
        self,
        run: IngestionRun,
        parser: ParserVersion,
        payload: dict[str, Any] | None,
        reason: str,
        source_record_key: str | None = None,
        error_class: str = "validation",
        raw_payload: str | None = None,
    ) -> QuarantineRecord:
        quarantine = QuarantineRecord(
            source_id=run.source_id,
            ingestion_run_id=run.id,
            parser_version=parser,
            source_record_key=source_record_key,
            payload=payload,
            raw_payload=raw_payload,
            error_class=error_class,
            reason=reason,
        )
        self.session.add(quarantine)
        run.rejected_count += 1
        return quarantine
