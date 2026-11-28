from datetime import UTC, datetime

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from nexcve_api.db.base import Base, Source, Vulnerability
from nexcve_api.main import app
from nexcve_api.timeline import TimelineQueryService, TimelineRecorder


def test_timeline_event_recording_is_idempotent_and_queryable() -> None:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        source = Source(key="test-source", name="Test source")
        vulnerability = Vulnerability(canonical_id="CVE-2026-1234")
        session.add_all([source, vulnerability])
        session.commit()
        recorder = TimelineRecorder(session)
        when = datetime(2026, 1, 2, tzinfo=UTC)
        recorder.record(
            vulnerability.id,
            "cvss_changed",
            "event-1",
            source_id=source.id,
            event_at=when,
            payload={"score": 7.5},
        )
        recorder.record(
            vulnerability.id,
            "cvss_changed",
            "event-1",
            source_id=source.id,
            event_at=when,
            payload={"score": 7.5},
        )
        session.commit()
        events, total = TimelineQueryService(session).events("CVE-2026-1234")
        assert total == 1
        assert len(events) == 1
        assert events[0].payload == {"score": 7.5}


def test_timeline_query_filters_and_orders() -> None:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        vulnerability = Vulnerability(canonical_id="CVE-2026-1234")
        session.add(vulnerability)
        session.commit()
        recorder = TimelineRecorder(session)
        for index in (2, 1):
            recorder.record(
                vulnerability.id,
                "reference_changed",
                f"event-{index}",
                event_at=datetime(2026, 1, index, tzinfo=UTC),
            )
        session.commit()
        events, total = TimelineQueryService(session).events(
            "CVE-2026-1234", event_type="reference_changed", page=1, page_size=1
        )
        assert total == 2
        assert len(events) == 1
        assert events[0].event_key == "event-1"


def test_timeline_api_routes_are_registered() -> None:
    paths = {route.path for route in app.routes}
    assert "/v1/vulnerabilities/{cve_id}/timeline" in paths
    assert "/v1/vulnerabilities/{cve_id}/source-comparison" in paths
