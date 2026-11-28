import hashlib
import json
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from nexcve_api.db.base import (
    AffectedProduct,
    CvssMetric,
    CweClassification,
    EpssObservation,
    KevRecord,
    NvdApplicability,
    NvdReference,
    Product,
    Source,
    Vendor,
    Vulnerability,
)
from nexcve_api.db.session import get_session
from nexcve_api.quality import QualityEvaluator

router = APIRouter(prefix="/v1", tags=["public"])


class Page(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: list[dict[str, Any]]
    page: int
    page_size: int
    total: int


def _dt(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _metric(item: CvssMetric) -> dict[str, Any]:
    return {
        "id": str(item.id),
        "version": item.version,
        "vector": item.vector,
        "base_score": float(item.base_score) if item.base_score is not None else None,
        "severity": item.severity,
        "exploitability_score": float(item.exploitability_score)
        if item.exploitability_score is not None
        else None,
        "impact_score": float(item.impact_score) if item.impact_score is not None else None,
        "published_at": _dt(item.published_at),
        "source_id": str(item.source_id) if item.source_id else None,
    }


def _product(item: AffectedProduct) -> dict[str, Any]:
    product = item.product
    return {
        "id": str(item.id),
        "vendor": product.vendor.canonical_name if product.vendor else None,
        "product": product.canonical_name,
        "ecosystem": product.ecosystem,
        "version": item.product_version.version if item.product_version else None,
        "version_start": item.version_start,
        "version_end": item.version_end,
        "version_start_inclusive": item.version_start_inclusive,
        "version_end_inclusive": item.version_end_inclusive,
        "status": item.status,
    }


def _kev(item: KevRecord) -> dict[str, Any]:
    return {
        "id": str(item.id),
        "vulnerability_name": item.vulnerability_name,
        "short_description": item.short_description,
        "date_added": _dt(item.date_added),
        "due_date": _dt(item.due_date),
        "vendor_project": item.vendor_project,
        "product": item.product,
        "required_action": item.required_action,
        "known_ransomware_campaign_use": item.known_ransomware_campaign_use,
        "forensic_triage": item.forensic_triage,
        "notes": item.notes,
        "catalog_version": item.catalog_version,
        "source_id": str(item.source_id),
    }


def _epss(item: EpssObservation) -> dict[str, Any]:
    return {
        "id": str(item.id),
        "score": float(item.score),
        "percentile": float(item.percentile) if item.percentile is not None else None,
        "score_at": _dt(item.score_at),
        "observed_at": _dt(item.observed_at),
        "source_id": str(item.source_id),
    }


def _profile(vulnerability: Vulnerability, session: Session) -> dict[str, Any]:
    metrics = session.scalars(
        select(CvssMetric).where(CvssMetric.vulnerability_id == vulnerability.id)
    ).all()
    cwes = session.scalars(
        select(CweClassification).where(CweClassification.vulnerability_id == vulnerability.id)
    ).all()
    products = session.scalars(
        select(AffectedProduct)
        .where(AffectedProduct.vulnerability_id == vulnerability.id)
        .join(AffectedProduct.product)
        .join(Product.vendor, isouter=True)
    ).all()
    kev = session.scalars(
        select(KevRecord).where(KevRecord.vulnerability_id == vulnerability.id)
    ).all()
    epss = session.scalars(
        select(EpssObservation)
        .where(EpssObservation.vulnerability_id == vulnerability.id)
        .order_by(EpssObservation.score_at.desc())
    ).all()
    references = (
        session.execute(
            select(NvdReference).where(NvdReference.vulnerability_id == vulnerability.id)
        )
        .scalars()
        .all()
    )
    applicability = session.scalars(
        select(NvdApplicability).where(NvdApplicability.vulnerability_id == vulnerability.id)
    ).all()
    quality = QualityEvaluator(session).evaluate(vulnerability.canonical_id)
    latest_epss = epss[0] if epss else None
    source_ids = {
        value
        for values in (metrics, cwes, kev, epss, references, applicability)
        for item in values
        for value in [getattr(item, "source_id", None)]
        if value is not None
    }
    sources = (
        session.scalars(select(Source).where(Source.id.in_(source_ids))).all() if source_ids else []
    )
    return {
        "cve_id": vulnerability.canonical_id,
        "description": vulnerability.description,
        "published_at": _dt(vulnerability.published_at),
        "modified_at": _dt(vulnerability.modified_at),
        "lifecycle_status": vulnerability.lifecycle_status,
        "cvss": [_metric(item) for item in metrics],
        "cwe": [
            {
                "id": item.cwe_id,
                "name": item.name,
                "language": item.language,
                "description": item.description,
            }
            for item in cwes
        ],
        "affected_products": [_product(item) for item in products],
        "kev": [_kev(item) for item in kev],
        "epss": _epss(latest_epss) if latest_epss else None,
        "references": [
            {"url": item.url, "source_name": item.source_name, "tags": item.tags}
            for item in references
        ],
        "sources": [{"id": str(item.id), "key": item.key, "name": item.name} for item in sources],
        "applicability": [
            {
                "configuration_id": item.configuration_id,
                "criteria": item.match_criteria_id,
                "cpe_name": item.cpe_name,
                "vulnerable": item.vulnerable,
                "tree": item.tree,
            }
            for item in applicability
        ],
        "quality": {
            "findings": [item.__dict__ for item in quality.findings],
            "completeness": quality.completeness,
            "source_coverage": quality.source_coverage,
            "freshness": quality.freshness,
        },
    }


@router.get("/vulnerabilities/{cve_id}", summary="Get an integrated CVE profile")
def vulnerability_profile(
    cve_id: str, request: Request, response: Response, session: Session = Depends(get_session)
) -> dict[str, Any]:
    vulnerability = session.scalar(
        select(Vulnerability).where(Vulnerability.canonical_id == cve_id.upper())
    )
    if vulnerability is None:
        raise HTTPException(
            status_code=404, detail={"code": "not_found", "message": "CVE not found"}
        )
    body = _profile(vulnerability, session)
    etag = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    response.headers["ETag"] = f'"{etag}"'
    response.headers["Cache-Control"] = "public, max-age=60, must-revalidate"
    if request.headers.get("if-none-match") == f'"{etag}"':
        response.status_code = 304
        return {}
    return body


@router.get("/vulnerabilities", response_model=Page, summary="List vulnerabilities")
def vulnerabilities(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    cve_id: str | None = Query(None, min_length=4, max_length=50),
    q: str | None = Query(None, min_length=2, max_length=200),
    severity: str | None = Query(None, min_length=1, max_length=20),
    kev: bool | None = None,
    cwe: str | None = Query(None, min_length=3, max_length=50),
    vendor: str | None = Query(None, min_length=1, max_length=255),
    product: str | None = Query(None, min_length=1, max_length=255),
    published_from: datetime | None = None,
    published_to: datetime | None = None,
    modified_from: datetime | None = None,
    modified_to: datetime | None = None,
    sort: Literal["published", "modified", "score", "cve_id"] = "modified",
    session: Session = Depends(get_session),
) -> Page:
    if published_from and published_to and published_from > published_to:
        raise HTTPException(
            422, detail={"code": "invalid_range", "message": "publication range is invalid"}
        )
    if modified_from and modified_to and modified_from > modified_to:
        raise HTTPException(
            422, detail={"code": "invalid_range", "message": "modification range is invalid"}
        )
    query = select(Vulnerability).distinct()
    if cve_id:
        query = query.where(Vulnerability.canonical_id == cve_id.upper())
    if q:
        term = f"%{q.casefold()}%"
        query = query.where(
            or_(
                func.lower(Vulnerability.canonical_id).like(term),
                func.lower(Vulnerability.description).like(term),
            )
        )
    if published_from:
        query = query.where(Vulnerability.published_at >= published_from)
    if published_to:
        query = query.where(Vulnerability.published_at <= published_to)
    if modified_from:
        query = query.where(Vulnerability.modified_at >= modified_from)
    if modified_to:
        query = query.where(Vulnerability.modified_at <= modified_to)
    if severity:
        query = query.join(CvssMetric).where(func.upper(CvssMetric.severity) == severity.upper())
    if cwe:
        query = query.join(CweClassification).where(CweClassification.cwe_id == cwe)
    if kev is not None:
        query = query.join(KevRecord).where(
            KevRecord.id.is_not(None) if kev else ~Vulnerability.kev_records.any()
        )
    if vendor or product:
        query = query.join(AffectedProduct).join(Product).join(Vendor, isouter=True)
        if vendor:
            query = query.where(func.lower(Vendor.canonical_name) == vendor.lower())
        if product:
            query = query.where(func.lower(Product.canonical_name) == product.lower())
    if sort == "score":
        query = query.outerjoin(CvssMetric).order_by(
            CvssMetric.base_score.desc().nulls_last(), Vulnerability.canonical_id.asc()
        )
    elif sort == "published":
        query = query.order_by(
            Vulnerability.published_at.desc().nulls_last(), Vulnerability.canonical_id.asc()
        )
    elif sort == "modified":
        query = query.order_by(
            Vulnerability.modified_at.desc().nulls_last(), Vulnerability.canonical_id.asc()
        )
    else:
        query = query.order_by(Vulnerability.canonical_id.asc())
    total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = session.scalars(query.offset((page - 1) * page_size).limit(page_size)).all()
    return Page(
        items=[
            {
                "cve_id": row.canonical_id,
                "description": row.description,
                "published_at": _dt(row.published_at),
                "modified_at": _dt(row.modified_at),
            }
            for row in rows
        ],
        page=page,
        page_size=page_size,
        total=total,
    )


@router.get("/vulnerabilities/{cve_id}/cvss", summary="Get CVSS assessments")
def cvss(cve_id: str, session: Session = Depends(get_session)) -> dict[str, Any]:
    item = session.scalar(select(Vulnerability).where(Vulnerability.canonical_id == cve_id.upper()))
    if not item:
        raise HTTPException(404, detail={"code": "not_found", "message": "CVE not found"})
    return {"items": [_metric(value) for value in item.cvss_metrics]}


@router.get("/vulnerabilities/{cve_id}/cwe", summary="Get CWE classifications")
def cwe(cve_id: str, session: Session = Depends(get_session)) -> dict[str, Any]:
    item = session.scalar(select(Vulnerability).where(Vulnerability.canonical_id == cve_id.upper()))
    if not item:
        raise HTTPException(404, detail={"code": "not_found", "message": "CVE not found"})
    return {
        "items": [
            {"id": v.cwe_id, "name": v.name, "description": v.description}
            for v in item.cwe_classifications
        ]
    }


@router.get("/vulnerabilities/{cve_id}/products", summary="Get affected products")
def products(cve_id: str, session: Session = Depends(get_session)) -> dict[str, Any]:
    item = session.scalar(select(Vulnerability).where(Vulnerability.canonical_id == cve_id.upper()))
    if not item:
        raise HTTPException(404, detail={"code": "not_found", "message": "CVE not found"})
    return {"items": [_product(v) for v in item.products]}


@router.get("/vulnerabilities/{cve_id}/kev", summary="Get KEV records")
def kev(cve_id: str, session: Session = Depends(get_session)) -> dict[str, Any]:
    item = session.scalar(select(Vulnerability).where(Vulnerability.canonical_id == cve_id.upper()))
    if not item:
        raise HTTPException(404, detail={"code": "not_found", "message": "CVE not found"})
    return {"items": [_kev(v) for v in item.kev_records]}


@router.get("/vulnerabilities/{cve_id}/epss", summary="Get EPSS observations")
def epss(cve_id: str, session: Session = Depends(get_session)) -> dict[str, Any]:
    item = session.scalar(select(Vulnerability).where(Vulnerability.canonical_id == cve_id.upper()))
    if not item:
        raise HTTPException(404, detail={"code": "not_found", "message": "CVE not found"})
    return {"items": [_epss(v) for v in item.epss_observations]}


@router.get("/vulnerabilities/{cve_id}/references", summary="Get references")
def references(cve_id: str, session: Session = Depends(get_session)) -> dict[str, Any]:
    item = session.scalar(select(Vulnerability).where(Vulnerability.canonical_id == cve_id.upper()))
    if not item:
        raise HTTPException(404, detail={"code": "not_found", "message": "CVE not found"})
    values = session.scalars(
        select(NvdReference).where(NvdReference.vulnerability_id == item.id)
    ).all()
    return {"items": [{"url": v.url, "source_name": v.source_name, "tags": v.tags} for v in values]}
