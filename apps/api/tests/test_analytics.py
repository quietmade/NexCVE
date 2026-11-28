from datetime import UTC, datetime

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from nexcve_api.analytics import AnalyticsService
from nexcve_api.db.base import Base, CvssMetric, Vulnerability


def test_analytics_overview_and_trends_use_database_aggregates() -> None:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        session.add_all(
            [
                Vulnerability(
                    canonical_id="CVE-2026-0001",
                    published_at=datetime(2026, 1, 2, tzinfo=UTC),
                ),
                Vulnerability(canonical_id="CVE-2026-0002"),
            ]
        )
        session.flush()
        first = session.scalar(
            select(Vulnerability).where(Vulnerability.canonical_id == "CVE-2026-0001")
        )
        session.add(
            CvssMetric(
                vulnerability_id=first.id,
                version="3.1",
                base_score=9.1,
                severity="CRITICAL",
            )
        )
        session.commit()

        service = AnalyticsService(session)
        overview = service.overview()
        assert overview["total_indexed"] == 2
        assert overview["critical"] == 1
        assert overview["published_with_dates"] == 1
        assert service.trends("published_at", "month") == [{"period": "2026-01", "count": 1}]
