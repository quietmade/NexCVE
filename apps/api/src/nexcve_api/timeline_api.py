from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query
from fastapi.encoders import jsonable_encoder
from sqlalchemy.orm import Session

from nexcve_api.db.session import get_session
from nexcve_api.timeline import TimelineQueryService

router = APIRouter(prefix="/v1/vulnerabilities", tags=["history"])


def _event(value: Any) -> dict[str, Any]:
    return {
        "id": str(value.id),
        "event_type": value.event_type,
        "event_key": value.event_key,
        "source_id": str(value.source_id) if value.source_id else None,
        "raw_observation_id": str(value.raw_observation_id) if value.raw_observation_id else None,
        "event_at": value.event_at.isoformat() if value.event_at else None,
        "observed_at": value.observed_at.isoformat() if value.observed_at else None,
        "evidence_uri": value.evidence_uri,
        "payload": value.payload,
    }


@router.get("/{cve_id}/timeline")
def timeline(
    cve_id: str,
    event_type: str | None = None,
    source: str | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=100),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    items, total = TimelineQueryService(session).events(
        cve_id,
        event_type=event_type,
        source_key=source,
        start=start,
        end=end,
        page=page,
        page_size=page_size,
    )
    return {
        "items": [_event(item) for item in items],
        "page": page,
        "page_size": page_size,
        "total": total,
    }


@router.get("/{cve_id}/revisions")
def revisions(cve_id: str, session: Session = Depends(get_session)) -> dict[str, Any]:
    return {
        "items": [
            {
                "id": str(item.id),
                "revision_number": item.revision_number,
                "generated_at": item.generated_at.isoformat(),
                "is_current": item.is_current,
                "snapshot": item.snapshot,
            }
            for item in TimelineQueryService(session).revisions(cve_id)
        ]
    }


def _typed(items: list[Any]) -> dict[str, Any]:
    return {
        "items": [
            {
                column.name: jsonable_encoder(getattr(item, column.name))
                for column in item.__table__.columns
                if column.name not in {"vulnerability_id", "source_id", "raw_observation_id"}
            }
            for item in items
        ]
    }


@router.get("/{cve_id}/cvss-history")
def cvss_history(cve_id: str, session: Session = Depends(get_session)) -> dict[str, Any]:
    return _typed(list(TimelineQueryService(session).cvss_history(cve_id)))


@router.get("/{cve_id}/kev-history")
def kev_history(cve_id: str, session: Session = Depends(get_session)) -> dict[str, Any]:
    return _typed(list(TimelineQueryService(session).kev_history(cve_id)))


@router.get("/{cve_id}/epss-history")
def epss_history(cve_id: str, session: Session = Depends(get_session)) -> dict[str, Any]:
    return _typed(list(TimelineQueryService(session).epss_history(cve_id)))


@router.get("/{cve_id}/source-comparison")
def source_comparison(
    cve_id: str,
    field: str = Query(..., min_length=1, max_length=255),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    pairs = TimelineQueryService(session).source_comparison(cve_id, field)
    return {
        "items": [
            {
                "source_id": str(assertion.source_id),
                "assertion_id": str(assertion.id),
                "assertion_key": assertion.assertion_key,
                "status": assertion.status,
                "value": version.value,
                "observed_at": version.observed_at.isoformat(),
                "effective_at": (
                    version.source_effective_at.isoformat() if version.source_effective_at else None
                ),
            }
            for assertion, version in pairs
        ]
    }
