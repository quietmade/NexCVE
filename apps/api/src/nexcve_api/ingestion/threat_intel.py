import hashlib
import json
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from nexcve_api.db.base import (
    EpssObservation,
    IngestionRun,
    KevRecord,
    ParserVersion,
    RawObservation,
    Source,
    Vulnerability,
)
from nexcve_api.ingestion.engine import (
    RUN_COMPLETED,
    RUN_FAILED,
    RUN_PARTIAL,
    RUN_PENDING,
    RUNNING,
    IngestionEngine,
)
from nexcve_api.ingestion.epss import EpssAdapter
from nexcve_api.ingestion.kev import KevAdapter
from nexcve_api.ingestion.types import RecordValidationError, SourceRecord
from nexcve_api.timeline import TimelineRecorder


class ThreatIntelEngine:
    def __init__(self, session: Session):
        self.session = session
        self.base = IngestionEngine(session)

    def run(
        self,
        adapter: KevAdapter | EpssAdapter,
        source: Source,
        source_revision: str | None = None,
    ) -> IngestionRun:
        parser = self._parser(adapter)
        run = IngestionRun(source=source, parser_version=parser, status=RUN_PENDING)
        self.session.add(run)
        self.session.flush()
        run.status = RUNNING
        try:
            for record in adapter.records():
                self._process(run, record, adapter)
            run.status = RUN_PARTIAL if run.rejected_count else RUN_COMPLETED
            run.completed_at = datetime.now().astimezone()
            self.session.commit()
            if source_revision:
                checkpoint = self.base._checkpoint(source)
                checkpoint.source_revision = source_revision
                checkpoint.acquired_revision = source_revision
                checkpoint.last_run_id = run.id
                checkpoint.processing_status = run.status
                checkpoint.acquisition_status = "SUCCESS"
                if run.status == RUN_COMPLETED:
                    checkpoint.processed_revision = source_revision
                self.session.commit()
            return run
        except Exception as exc:
            self.session.rollback()
            run = self.session.get(IngestionRun, run.id)
            if run is not None:
                run.status = RUN_FAILED
                run.error_class = type(exc).__name__
                run.error_message = str(exc)
                run.completed_at = datetime.now().astimezone()
                self.session.add(run)
                self.session.commit()
            raise

    def _parser(self, adapter: Any) -> ParserVersion:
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

    def _process(self, run: IngestionRun, record: SourceRecord, adapter: Any) -> None:
        run.processed_count += 1
        checksum = self._checksum(record.payload)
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
        vulnerability = self.session.scalar(
            select(Vulnerability).where(Vulnerability.canonical_id == record.cve_id)
        )
        if vulnerability is None:
            self.base.quarantine(
                run,
                self._parser(adapter),
                record.payload,
                "CVE is not present in the canonical CVE records",
                record.source_record_key,
            )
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
        self.session.flush()
        if isinstance(adapter, KevAdapter):
            self._kev(run, vulnerability, observation, record)
        else:
            self._epss(run, vulnerability, observation, record)
        TimelineRecorder(self.session).record(
            vulnerability.id,
            "kev_changed" if isinstance(adapter, KevAdapter) else "epss_changed",
            f"{run.source_id}:{record.source_record_key}:{checksum}",
            source_id=run.source_id,
            raw_observation_id=observation.id,
            event_at=record.source_published_at,
            evidence_uri=record.source_reference,
            payload={"source_record_key": record.source_record_key},
        )
        run.accepted_count += 1

    def _kev(
        self,
        run: IngestionRun,
        vulnerability: Vulnerability,
        observation: RawObservation,
        record: SourceRecord,
    ) -> None:
        payload = record.payload
        self.session.add(
            KevRecord(
                vulnerability=vulnerability,
                source_id=run.source_id,
                observation=observation,
                vulnerability_name=payload.get("vulnerabilityName"),
                vendor_project=payload.get("vendorProject"),
                product=payload.get("product"),
                short_description=payload.get("shortDescription"),
                date_added=record.source_published_at,
                due_date=self._date(payload.get("dueDate")),
                required_action=payload.get("requiredAction"),
                known_ransomware_campaign_use=payload.get("knownRansomwareCampaignUse"),
                forensic_triage=payload.get("forensicTriage"),
                notes=payload.get("notes"),
                catalog_version=payload.get("_catalogVersion"),
            )
        )

    def _epss(
        self,
        run: IngestionRun,
        vulnerability: Vulnerability,
        observation: RawObservation,
        record: SourceRecord,
    ) -> None:
        payload = record.payload
        score = float(payload["epss"])
        percentile = (
            float(payload["percentile"]) if payload.get("percentile") not in (None, "") else None
        )
        self.session.add(
            EpssObservation(
                vulnerability=vulnerability,
                source_id=run.source_id,
                raw_observation_id=observation.id,
                score=score,
                percentile=percentile,
                score_at=record.source_published_at,
            )
        )

    @staticmethod
    def _checksum(payload: dict[str, Any]) -> str:
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()

    @staticmethod
    def _date(value: Any) -> datetime | None:
        if value in (None, ""):
            return None
        try:
            return datetime.fromisoformat(str(value))
        except ValueError as exc:
            raise RecordValidationError("KEV dueDate is invalid") from exc
