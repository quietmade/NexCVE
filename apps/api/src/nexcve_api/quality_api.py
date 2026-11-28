from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from nexcve_api.db.session import get_session
from nexcve_api.quality import QualityEvaluator, ReconciliationService

router = APIRouter(prefix="/v1/vulnerabilities", tags=["quality"])


def _summary(value: Any) -> dict[str, Any]:
    return {
        "cve_id": value.cve_id,
        "findings": [
            {
                "rule_id": item.rule_id,
                "severity": item.severity,
                "entity": item.entity,
                "message": item.message,
                "source_id": item.source_id,
            }
            for item in value.findings
        ],
        "completeness": value.completeness,
        "source_coverage": value.source_coverage,
        "agreement": value.agreement,
        "freshness": value.freshness,
    }


@router.get("/{cve_id}/quality")
def quality(cve_id: str, session: Session = Depends(get_session)) -> dict[str, Any]:
    return _summary(QualityEvaluator(session).evaluate(cve_id))


@router.get("/{cve_id}/quality/findings")
def quality_findings(
    cve_id: str,
    severity: str | None = Query(None, min_length=1, max_length=20),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    result = QualityEvaluator(session).evaluate(cve_id)
    findings = result.findings
    if severity:
        findings = tuple(item for item in findings if item.severity == severity.casefold())
    return {
        "items": [
            {
                "rule_id": item.rule_id,
                "severity": item.severity,
                "entity": item.entity,
                "message": item.message,
                "source_id": item.source_id,
            }
            for item in findings
        ],
        "total": len(findings),
    }


@router.get("/{cve_id}/quality/reconciliation")
def quality_reconciliation(
    cve_id: str,
    field: str = Query(..., min_length=1, max_length=255),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    result = ReconciliationService(session).assertions(cve_id, field)
    return {
        "field": result.field,
        "status": result.status,
        "contributions": [
            {
                "source_key": item.source_key,
                "value": item.value,
                "observation_id": item.observation_id,
                "observed_at": item.observed_at.isoformat() if item.observed_at else None,
            }
            for item in result.contributions
        ],
    }


@router.get("/{cve_id}/quality/completeness")
def quality_completeness(cve_id: str, session: Session = Depends(get_session)) -> dict[str, Any]:
    result = QualityEvaluator(session).evaluate(cve_id)
    return {
        "cve_id": cve_id,
        "completeness": result.completeness,
        "source_coverage": result.source_coverage,
        "freshness": result.freshness,
    }
