import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from nexcve_api.db.base import (
    CvssMetric,
    CweClassification,
    EpssObservation,
    KevRecord,
    NvdApplicability,
    NvdReference,
    RawObservation,
    Source,
    Vulnerability,
)

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")
CWE_PATTERN = re.compile(r"^CWE-\d+$")
VALID_STATUSES = {"PUBLISHED", "RESERVED", "REJECTED"}
VALID_SEVERITIES = {"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"}


@dataclass(frozen=True)
class QualityFinding:
    rule_id: str
    severity: str
    entity: str
    message: str
    source_id: str | None = None


@dataclass(frozen=True)
class QualitySummary:
    cve_id: str
    findings: tuple[QualityFinding, ...]
    completeness: dict[str, float | None]
    source_coverage: dict[str, Any]
    agreement: dict[str, Any]
    freshness: dict[str, Any]


@dataclass(frozen=True)
class Contribution:
    source_key: str
    value: Any
    observation_id: str | None = None
    observed_at: datetime | None = None


@dataclass(frozen=True)
class ReconciliationResult:
    field: str
    status: str
    contributions: tuple[Contribution, ...]


class ReconciliationService:
    def __init__(self, session: Session):
        self.session = session

    def compare_values(
        self, cve_id: str, field: str, values: list[tuple[str, Any]]
    ) -> ReconciliationResult:
        contributions = tuple(
            Contribution(source_key=source, value=value) for source, value in values
        )
        distinct = {self._canonical(value) for _, value in values}
        status = "agree" if len(distinct) <= 1 else "conflict"
        return ReconciliationResult(field=field, status=status, contributions=contributions)

    @staticmethod
    def _canonical(value: Any) -> str:
        if isinstance(value, str):
            return " ".join(value.split()).casefold()
        return repr(value)

    def assertions(self, cve_id: str, field: str) -> ReconciliationResult:
        from nexcve_api.timeline import TimelineQueryService

        pairs = TimelineQueryService(self.session).source_comparison(cve_id, field)
        values = [
            (self.session.get(Source, assertion.source_id).key, version.value)
            for assertion, version in pairs
        ]
        return self.compare_values(cve_id, field, values)


class QualityEvaluator:
    def __init__(self, session: Session):
        self.session = session

    def evaluate(self, cve_id: str) -> QualitySummary:
        vulnerability = self.session.scalar(
            select(Vulnerability).where(Vulnerability.canonical_id == cve_id)
        )
        if vulnerability is None:
            return QualitySummary(
                cve_id=cve_id,
                findings=(
                    QualityFinding(
                        "CVE.RECORD.NOT_FOUND", "error", "vulnerability", "CVE was not found"
                    ),
                ),
                completeness={},
                source_coverage={},
                agreement={"status": "unavailable"},
                freshness={"latest_observation_at": None},
            )
        findings: list[QualityFinding] = []
        self._validate_cve(vulnerability, findings)
        cvss = list(
            self.session.scalars(
                select(CvssMetric).where(CvssMetric.vulnerability_id == vulnerability.id)
            )
        )
        cwes = list(
            self.session.scalars(
                select(CweClassification).where(
                    CweClassification.vulnerability_id == vulnerability.id
                )
            )
        )
        kev = list(
            self.session.scalars(
                select(KevRecord).where(KevRecord.vulnerability_id == vulnerability.id)
            )
        )
        epss = list(
            self.session.scalars(
                select(EpssObservation).where(EpssObservation.vulnerability_id == vulnerability.id)
            )
        )
        applicability = list(
            self.session.scalars(
                select(NvdApplicability).where(
                    NvdApplicability.vulnerability_id == vulnerability.id
                )
            )
        )
        references = list(
            self.session.scalars(
                select(NvdReference).where(NvdReference.vulnerability_id == vulnerability.id)
            )
        )
        self._validate_cvss(cvss, findings)
        self._validate_cwe(cwes, findings)
        self._validate_kev(kev, findings)
        self._validate_epss(epss, findings)
        self._validate_nvd(applicability, references, findings)
        observations = list(
            self.session.scalars(
                select(RawObservation).where(RawObservation.source_id.is_not(None))
            )
        )
        latest = max((item.retrieved_at for item in observations), default=None)
        source_ids = {str(item.source_id) for item in observations}
        completeness = {
            "canonical_id": 1.0 if vulnerability.canonical_id else 0.0,
            "description": 1.0 if vulnerability.description else 0.0,
            "published_at": 1.0 if vulnerability.published_at else 0.0,
            "modified_at": 1.0 if vulnerability.modified_at else 0.0,
            "lifecycle_status": 1.0 if vulnerability.lifecycle_status else 0.0,
        }
        return QualitySummary(
            cve_id=cve_id,
            findings=tuple(findings),
            completeness=completeness,
            source_coverage={
                "source_count": len(source_ids),
                "observation_count": len(observations),
            },
            agreement={"status": "available" if source_ids else "unavailable"},
            freshness={"latest_observation_at": latest.isoformat() if latest else None},
        )

    @staticmethod
    def _validate_cve(vulnerability: Vulnerability, findings: list[QualityFinding]) -> None:
        if not CVE_PATTERN.fullmatch(vulnerability.canonical_id):
            findings.append(
                QualityFinding("CVE.ID.INVALID", "error", "vulnerability", "Invalid CVE identifier")
            )
        if not vulnerability.description:
            findings.append(
                QualityFinding(
                    "CVE.DESCRIPTION.REQUIRED", "warning", "vulnerability", "Description is missing"
                )
            )
        if (
            vulnerability.published_at
            and vulnerability.modified_at
            and vulnerability.modified_at < vulnerability.published_at
        ):
            findings.append(
                QualityFinding(
                    "CVE.DATES.ORDER",
                    "error",
                    "vulnerability",
                    "Modified date precedes publication date",
                )
            )
        if vulnerability.lifecycle_status and vulnerability.lifecycle_status not in VALID_STATUSES:
            findings.append(
                QualityFinding(
                    "CVE.STATUS.INVALID",
                    "error",
                    "vulnerability",
                    "Lifecycle status is unsupported",
                )
            )

    @staticmethod
    def _validate_cvss(metrics: list[CvssMetric], findings: list[QualityFinding]) -> None:
        for metric in metrics:
            if metric.base_score is not None and not 0 <= float(metric.base_score) <= 10:
                findings.append(
                    QualityFinding(
                        "CVSS.SCORE.RANGE", "error", "cvss_metric", "Base score is outside 0..10"
                    )
                )
            if metric.severity and metric.severity.upper() not in VALID_SEVERITIES:
                findings.append(
                    QualityFinding(
                        "CVSS.SEVERITY.INVALID", "error", "cvss_metric", "Severity is unsupported"
                    )
                )
            if not metric.vector:
                findings.append(
                    QualityFinding(
                        "CVSS.VECTOR.MISSING", "warning", "cvss_metric", "Vector is missing"
                    )
                )

    @staticmethod
    def _validate_cwe(cwes: list[CweClassification], findings: list[QualityFinding]) -> None:
        seen: set[tuple[str, str | None]] = set()
        for item in cwes:
            key = (item.cwe_id, str(item.source_id))
            if not CWE_PATTERN.fullmatch(item.cwe_id):
                findings.append(
                    QualityFinding(
                        "CWE.ID.INVALID",
                        "error",
                        "cwe_classification",
                        "CWE identifier is malformed",
                    )
                )
            if key in seen:
                findings.append(
                    QualityFinding(
                        "CWE.DUPLICATE",
                        "warning",
                        "cwe_classification",
                        "Duplicate CWE classification",
                    )
                )
            seen.add(key)

    @staticmethod
    def _validate_kev(records: list[KevRecord], findings: list[QualityFinding]) -> None:
        for record in records:
            if not record.date_added:
                findings.append(
                    QualityFinding(
                        "KEV.DATE_ADDED.MISSING", "error", "kev_record", "KEV date added is missing"
                    )
                )
            if record.due_date and record.date_added and record.due_date < record.date_added:
                findings.append(
                    QualityFinding(
                        "KEV.DUE_DATE.ORDER", "error", "kev_record", "Due date precedes date added"
                    )
                )
            if (
                record.known_ransomware_campaign_use
                and record.known_ransomware_campaign_use not in {"Known", "Unknown"}
            ):
                findings.append(
                    QualityFinding(
                        "KEV.RANSOMWARE.INVALID",
                        "error",
                        "kev_record",
                        "Ransomware indicator is unsupported",
                    )
                )

    @staticmethod
    def _validate_epss(records: list[EpssObservation], findings: list[QualityFinding]) -> None:
        for record in records:
            if not 0 <= float(record.score) <= 1:
                findings.append(
                    QualityFinding(
                        "EPSS.SCORE.RANGE",
                        "error",
                        "epss_observation",
                        "EPSS score is outside 0..1",
                    )
                )
            if record.percentile is not None and not 0 <= float(record.percentile) <= 1:
                findings.append(
                    QualityFinding(
                        "EPSS.PERCENTILE.RANGE",
                        "error",
                        "epss_observation",
                        "EPSS percentile is outside 0..1",
                    )
                )

    @staticmethod
    def _validate_nvd(
        applicability: list[NvdApplicability],
        references: list[NvdReference],
        findings: list[QualityFinding],
    ) -> None:
        for item in applicability:
            if not isinstance(item.tree, dict):
                findings.append(
                    QualityFinding(
                        "NVD.CPE.TREE.INVALID",
                        "error",
                        "nvd_applicability",
                        "Applicability tree is not an object",
                    )
                )
        for reference in references:
            if not reference.url.startswith(("http://", "https://")):
                findings.append(
                    QualityFinding(
                        "NVD.REFERENCE.URL.INVALID",
                        "error",
                        "nvd_reference",
                        "Reference URL is invalid",
                    )
                )
