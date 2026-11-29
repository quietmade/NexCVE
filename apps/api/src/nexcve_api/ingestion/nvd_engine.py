from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from nexcve_api.db.base import (
    Assertion,
    AssertionVersion,
    CvssMetric,
    CweClassification,
    IngestionRun,
    NormalizedRevision,
    NvdApplicability,
    NvdReference,
    ParserVersion,
    RawObservation,
    RevisionAssertion,
    Source,
    Vulnerability,
)
from nexcve_api.ingestion.cve_list_v5 import CveListV5Adapter
from nexcve_api.ingestion.engine import (
    RUN_COMPLETED,
    RUN_FAILED,
    RUN_PARTIAL,
    RUN_PENDING,
    RUNNING,
    IngestionEngine,
)
from nexcve_api.ingestion.nvd import NvdAdapter
from nexcve_api.ingestion.types import SourceRecord
from nexcve_api.timeline import TimelineRecorder


class NvdEngine:
    def __init__(self, session: Session):
        self.session = session
        self.base = IngestionEngine(session)

    def run(
        self,
        adapter: NvdAdapter,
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
                self._process(run, parser, record)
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

    def _parser(self, adapter: NvdAdapter) -> ParserVersion:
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

    def _process(self, run: IngestionRun, parser: ParserVersion, record: SourceRecord) -> None:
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
        vulnerability = self.session.scalar(
            select(Vulnerability).where(Vulnerability.canonical_id == record.cve_id)
        )
        if vulnerability is None:
            self.base.quarantine(
                run,
                parser,
                record.payload,
                "CVE is not present in canonical records",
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
        self._metrics(run, vulnerability, observation, record.payload)
        self._weaknesses(run, vulnerability, observation, record.payload)
        self._references(run, vulnerability, observation, record.payload)
        self._configurations(run, vulnerability, observation, record.payload)
        assertion = Assertion(
            source_id=run.source_id,
            observation=observation,
            vulnerability=vulnerability,
            target_type="vulnerability",
            target_id=vulnerability.id,
            target_field="nvd_record",
            scope="record",
            assertion_key=f"{record.cve_id}:nvd_record",
            status="reported",
        )
        self.session.add(assertion)
        self.session.flush()
        version = AssertionVersion(
            assertion=assertion,
            version_number=1,
            value=record.payload,
            source_effective_at=record.source_updated_at or record.source_published_at,
            status="reported",
        )
        self.session.add(version)
        self.session.flush()
        number = (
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
            revision_number=number,
            parser_version=parser,
            snapshot={"source": "nvd", "cve_id": record.cve_id},
        )
        self.session.add(revision)
        self.session.flush()
        self.session.add(RevisionAssertion(revision=revision, assertion_version=version))
        TimelineRecorder(self.session).record(
            vulnerability.id,
            "nvd_enrichment_changed",
            f"{run.source_id}:{record.source_record_key}:{checksum}",
            source_id=run.source_id,
            raw_observation_id=observation.id,
            event_at=record.source_updated_at or record.source_published_at,
            evidence_uri=record.source_reference,
            payload={"source_record_key": record.source_record_key},
        )
        run.accepted_count += 1

    def _metrics(
        self,
        run: IngestionRun,
        vulnerability: Vulnerability,
        observation: RawObservation,
        payload: dict[str, Any],
    ) -> None:
        metrics = payload.get("metrics", {})
        if not isinstance(metrics, dict):
            return
        for version_key, entries in metrics.items():
            if not version_key.startswith("cvssMetric") or not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict) or not isinstance(entry.get("cvssData"), dict):
                    continue
                data = entry["cvssData"]
                score = data.get("baseScore")
                if not isinstance(score, int | float) or not 0 <= score <= 10:
                    continue
                self.session.add(
                    CvssMetric(
                        vulnerability=vulnerability,
                        source_id=run.source_id,
                        raw_observation_id=observation.id,
                        version=str(data.get("version", version_key.removeprefix("cvssMetric"))),
                        vector=data.get("vectorString"),
                        base_score=score,
                        severity=data.get("baseSeverity"),
                        exploitability_score=entry.get("exploitabilityScore"),
                        impact_score=entry.get("impactScore"),
                        metric_type=entry.get("type"),
                        assessment_source=entry.get("source"),
                        published_at=observation.source_updated_at,
                    )
                )

    def _weaknesses(
        self,
        run: IngestionRun,
        vulnerability: Vulnerability,
        observation: RawObservation,
        payload: dict[str, Any],
    ) -> None:
        # CWE identity is (vulnerability_id, cwe_id, source_id, raw_observation_id).
        # NVD can repeat the same CWE value across weakness entries or language
        # variants, which would insert duplicate identities in one flush. Keep one
        # deterministic row per identity; the raw observation retains every value.
        selected: dict[str, dict[str, Any]] = {}
        order: list[str] = []
        weaknesses = payload.get("weaknesses")
        if not isinstance(weaknesses, list):
            return
        for weakness in weaknesses:
            if not isinstance(weakness, dict):
                continue
            descriptions = weakness.get("description", [])
            if not isinstance(descriptions, list):
                continue
            for description in descriptions:
                if not isinstance(description, dict):
                    continue
                value = description.get("value")
                if not isinstance(value, str) or not value.startswith("CWE-"):
                    continue
                if value not in selected:
                    selected[value] = description
                    order.append(value)
                elif description.get("lang") == "en" and selected[value].get("lang") != "en":
                    selected[value] = description
        for value in order:
            description = selected[value]
            self.session.add(
                CweClassification(
                    vulnerability=vulnerability,
                    source_id=run.source_id,
                    raw_observation_id=observation.id,
                    cwe_id=value,
                    language=description.get("lang"),
                    description=description.get("value"),
                )
            )

    def _references(
        self,
        run: IngestionRun,
        vulnerability: Vulnerability,
        observation: RawObservation,
        payload: dict[str, Any],
    ) -> None:
        for reference in payload.get("references", []):
            if not isinstance(reference, dict) or not isinstance(reference.get("url"), str):
                continue
            self.session.add(
                NvdReference(
                    vulnerability=vulnerability,
                    source_id=run.source_id,
                    raw_observation_id=observation.id,
                    url=reference["url"],
                    source_name=reference.get("source"),
                    tags=reference.get("tags"),
                )
            )

    def _configurations(
        self,
        run: IngestionRun,
        vulnerability: Vulnerability,
        observation: RawObservation,
        payload: dict[str, Any],
    ) -> None:
        for configuration in payload.get("configurations", []):
            if not isinstance(configuration, dict):
                continue
            self._configuration_tree(
                run, vulnerability, observation, configuration, configuration.get("id")
            )

    def _configuration_tree(
        self,
        run: IngestionRun,
        vulnerability: Vulnerability,
        observation: RawObservation,
        node: dict[str, Any],
        configuration_id: str | None,
    ) -> None:
        for match in node.get("cpeMatch", []):
            if not isinstance(match, dict):
                continue
            criteria = match.get("criteria")
            cpe_names = match.get("matchCriteriaId")
            names = match.get("cpeName") or [{}]
            for name in names:
                self.session.add(
                    NvdApplicability(
                        vulnerability=vulnerability,
                        source_id=run.source_id,
                        raw_observation_id=observation.id,
                        configuration_id=configuration_id,
                        match_criteria_id=cpe_names,
                        cpe_name=name.get("cpe23Uri") or criteria,
                        vulnerable=match.get("vulnerable"),
                        version_start_including=match.get("versionStartIncluding"),
                        version_start_excluding=match.get("versionStartExcluding"),
                        version_end_including=match.get("versionEndIncluding"),
                        version_end_excluding=match.get("versionEndExcluding"),
                        tree=node,
                    )
                )
        for child in node.get("children", []):
            if isinstance(child, dict):
                self._configuration_tree(run, vulnerability, observation, child, configuration_id)
