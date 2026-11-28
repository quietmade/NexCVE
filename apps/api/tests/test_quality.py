from datetime import UTC, datetime

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from nexcve_api.db.base import Base, Source, Vulnerability
from nexcve_api.quality import QualityEvaluator, ReconciliationService


def quality_session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return Session(engine)


def test_quality_evaluator_reports_missing_description_and_completeness() -> None:
    with quality_session() as session:
        source = Source(key="cve-list-v5", name="CVE List")
        vulnerability = Vulnerability(
            canonical_id="CVE-2026-1234",
            published_at=datetime(2026, 1, 2, tzinfo=UTC),
        )
        session.add_all([source, vulnerability])
        session.commit()

        summary = QualityEvaluator(session).evaluate("CVE-2026-1234")

        assert any(item.rule_id == "CVE.DESCRIPTION.REQUIRED" for item in summary.findings)
        assert summary.completeness["description"] == 0.0
        assert summary.completeness["canonical_id"] == 1.0


def test_reconciliation_distinguishes_agreement_and_conflict() -> None:
    with quality_session() as session:
        source_a = Source(key="cve-list-v5", name="CVE List")
        source_b = Source(key="nvd", name="NVD")
        vulnerability = Vulnerability(canonical_id="CVE-2026-1234")
        session.add_all([source_a, source_b, vulnerability])
        session.flush()
        result = ReconciliationService(session).compare_values(
            "CVE-2026-1234",
            "description",
            [("cve-list-v5", "same"), ("nvd", "different")],
        )
        assert result.status == "conflict"
        assert {item.source_key for item in result.contributions} == {"cve-list-v5", "nvd"}


def test_quality_evaluation_is_repeatable() -> None:
    with quality_session() as session:
        session.add(Vulnerability(canonical_id="CVE-2026-1234", description="ok"))
        session.commit()
        evaluator = QualityEvaluator(session)
        first = evaluator.evaluate("CVE-2026-1234")
        second = evaluator.evaluate("CVE-2026-1234")
        assert first.findings == second.findings
        assert first.freshness["latest_observation_at"] is None
