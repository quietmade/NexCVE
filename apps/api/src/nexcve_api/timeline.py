from collections.abc import Sequence
from datetime import datetime
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from nexcve_api.db.base import (
    Assertion,
    AssertionVersion,
    EpssObservation,
    KevRecord,
    NormalizedRevision,
    Source,
    TimelineEvent,
    Vulnerability,
)


class TimelineRecorder:
    def __init__(self, session: Session):
        self.session = session

    def record(
        self,
        vulnerability_id: UUID,
        event_type: str,
        event_key: str,
        *,
        source_id: UUID | None = None,
        raw_observation_id: UUID | None = None,
        event_at: datetime | None = None,
        evidence_uri: str | None = None,
        payload: dict | None = None,
    ) -> TimelineEvent:
        event = self.session.scalar(
            select(TimelineEvent).where(
                TimelineEvent.vulnerability_id == vulnerability_id,
                TimelineEvent.event_key == event_key,
            )
        )
        if event is None:
            event = TimelineEvent(
                vulnerability_id=vulnerability_id,
                source_id=source_id,
                raw_observation_id=raw_observation_id,
                event_key=event_key,
                event_type=event_type,
                event_at=event_at,
                evidence_uri=evidence_uri,
                payload=payload,
            )
            self.session.add(event)
        return event


class TimelineQueryService:
    MAX_PAGE_SIZE = 100

    def __init__(self, session: Session):
        self.session = session

    def events(
        self,
        cve_id: str,
        *,
        event_type: str | None = None,
        source_key: str | None = None,
        start: datetime | None = None,
        end: datetime | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> tuple[Sequence[TimelineEvent], int]:
        page_size = min(max(page_size, 1), self.MAX_PAGE_SIZE)
        page = max(page, 1)
        query = (
            select(TimelineEvent)
            .join(Vulnerability)
            .outerjoin(Source, TimelineEvent.source_id == Source.id)
            .where(Vulnerability.canonical_id == cve_id)
        )
        if event_type:
            query = query.where(TimelineEvent.event_type == event_type)
        if source_key:
            query = query.where(Source.key == source_key)
        if start:
            query = query.where(TimelineEvent.event_at >= start)
        if end:
            query = query.where(TimelineEvent.event_at <= end)
        total = self.session.scalar(select(func.count()).select_from(query.subquery())) or 0
        query = (
            query.order_by(
                TimelineEvent.event_at.asc().nulls_last(),
                TimelineEvent.observed_at.asc(),
                TimelineEvent.event_key.asc(),
            )
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        return self.session.scalars(query).all(), total

    def revisions(self, cve_id: str) -> Sequence[NormalizedRevision]:
        return self.session.scalars(
            select(NormalizedRevision)
            .join(Vulnerability)
            .where(Vulnerability.canonical_id == cve_id)
            .order_by(NormalizedRevision.revision_number.asc())
        ).all()

    def cvss_history(self, cve_id: str) -> Sequence:
        from nexcve_api.db.base import CvssMetric

        return self.session.scalars(
            select(CvssMetric)
            .join(Vulnerability)
            .where(Vulnerability.canonical_id == cve_id)
            .order_by(CvssMetric.published_at.asc().nulls_last(), CvssMetric.id.asc())
        ).all()

    def kev_history(self, cve_id: str) -> Sequence[KevRecord]:
        return self.session.scalars(
            select(KevRecord)
            .join(Vulnerability)
            .where(Vulnerability.canonical_id == cve_id)
            .order_by(KevRecord.date_added.asc().nulls_last(), KevRecord.id.asc())
        ).all()

    def epss_history(self, cve_id: str) -> Sequence[EpssObservation]:
        return self.session.scalars(
            select(EpssObservation)
            .join(Vulnerability)
            .where(Vulnerability.canonical_id == cve_id)
            .order_by(EpssObservation.score_at.asc(), EpssObservation.id.asc())
        ).all()

    def source_comparison(self, cve_id: str, field: str) -> Sequence:
        return self.session.execute(
            select(Assertion, AssertionVersion)
            .join(AssertionVersion, AssertionVersion.assertion_id == Assertion.id)
            .join(Vulnerability)
            .where(
                Vulnerability.canonical_id == cve_id,
                Assertion.target_field == field,
            )
            .order_by(AssertionVersion.observed_at.asc())
        ).all()
