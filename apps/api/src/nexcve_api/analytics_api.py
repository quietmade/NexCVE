from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from nexcve_api.analytics import AnalyticsService
from nexcve_api.db.session import get_session

router = APIRouter(prefix="/v1/analytics", tags=["analytics"])


@router.get("/overview")
def overview(
    published_from: datetime | None = None,
    published_to: datetime | None = None,
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    return AnalyticsService(session).overview(
        published_from=published_from, published_to=published_to
    )


@router.get("/severity")
def severity(session: Session = Depends(get_session)) -> dict[str, Any]:
    service = AnalyticsService(session)
    counts = service._severity_counts(service._base())
    return {"items": [{"severity": key, "count": value} for key, value in sorted(counts.items())]}


@router.get("/publication-trends")
def publication_trends(
    interval: Literal["day", "week", "month"] = "month",
    start: datetime | None = None,
    end: datetime | None = None,
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    return {"items": AnalyticsService(session).trends("published_at", interval, start, end)}


@router.get("/modification-trends")
def modification_trends(
    interval: Literal["day", "week", "month"] = "month",
    start: datetime | None = None,
    end: datetime | None = None,
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    return {"items": AnalyticsService(session).trends("modified_at", interval, start, end)}


@router.get("/kev")
def kev(session: Session = Depends(get_session)) -> dict[str, Any]:
    return AnalyticsService(session).kev()


@router.get("/epss")
def epss(session: Session = Depends(get_session)) -> dict[str, Any]:
    return AnalyticsService(session).epss()


@router.get("/{kind}")
def ranking(
    kind: Literal["cwe", "vendors", "products"],
    limit: int = Query(10, ge=1, le=50),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    return {"items": AnalyticsService(session).ranking(kind.removesuffix("s"), limit)}
