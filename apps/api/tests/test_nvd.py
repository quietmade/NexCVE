import json
from datetime import UTC, datetime

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from nexcve_api.db.base import (
    Base,
    CvssMetric,
    CweClassification,
    NvdApplicability,
    NvdReference,
    RawObservation,
    Source,
    SourceSyncCheckpoint,
    Vulnerability,
)
from nexcve_api.ingestion.nvd import NvdAdapter, NvdApiClient, NvdPage
from nexcve_api.ingestion.nvd_engine import NvdEngine
from nexcve_api.ingestion.types import RecordValidationError


def response(score: float = 7.5) -> dict:
    return {
        "resultsPerPage": 1,
        "startIndex": 0,
        "totalResults": 1,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-1234",
                    "published": "2026-01-01T00:00:00.000Z",
                    "lastModified": "2026-01-02T00:00:00.000Z",
                    "descriptions": [{"lang": "en", "value": "Example"}],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "source": "nvd@nist.gov",
                                "type": "Primary",
                                "cvssData": {
                                    "version": "3.1",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    "baseScore": score,
                                    "baseSeverity": "HIGH",
                                },
                                "exploitabilityScore": 3.9,
                                "impactScore": 5.9,
                            }
                        ]
                    },
                    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-79"}]}],
                    "references": [
                        {
                            "url": "https://example.test/advisory",
                            "source": "vendor",
                            "tags": ["Vendor Advisory"],
                        }
                    ],
                    "configurations": [
                        {
                            "nodes": [{"operator": "OR"}],
                            "id": "cfg-1",
                            "operator": "OR",
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:example:product:*:*:*:*:*:*:*:*",
                                    "matchCriteriaId": "criteria-1",
                                    "versionStartIncluding": "1.0",
                                    "versionEndExcluding": "2.0",
                                }
                            ],
                        }
                    ],
                }
            }
        ],
    }


def test_nvd_adapter_parses_record_and_metadata() -> None:
    record = next(NvdAdapter(response()).records())
    assert record.cve_id == "CVE-2026-1234"
    assert record.source_updated_at is not None
    assert record.payload["metrics"]["cvssMetricV31"][0]["cvssData"]["version"] == "3.1"


@pytest.mark.parametrize("payload", [{}, {"vulnerabilities": [{}]}, {"vulnerabilities": "bad"}])
def test_nvd_adapter_rejects_invalid_response(payload: dict) -> None:
    with pytest.raises(RecordValidationError):
        list(NvdAdapter(payload).records())


def test_nvd_adapter_rejects_malformed_json() -> None:
    with pytest.raises(RecordValidationError, match="valid JSON"):
        list(NvdAdapter("{bad").records())


def test_nvd_client_builds_pagination_and_date_filters(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    class FakeResponse:
        def __enter__(self) -> "FakeResponse":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self) -> bytes:
            return json.dumps(response()).encode()

    def fake_urlopen(request: object, timeout: float) -> FakeResponse:
        seen.append(request.full_url)
        return FakeResponse()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    page = NvdApiClient(api_key="fixture", sleep=lambda _: None).fetch_page(
        start_index=10,
        results_per_page=20,
        last_mod_start_date=datetime(2026, 1, 1, tzinfo=UTC),
    )
    assert isinstance(page, NvdPage)
    assert "startIndex=10" in seen[0]
    assert "lastModStartDate=2026-01-01T00%3A00%3A00Z" in seen[0]


def test_nvd_engine_persists_cvss_cwe_references_cpe_and_history() -> None:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        source = Source(key="nvd", name="NVD")
        vulnerability = Vulnerability(canonical_id="CVE-2026-1234")
        db.add_all([source, vulnerability])
        db.commit()
        nvd = NvdEngine(db)

        nvd.run(NvdAdapter(response()), source, "nvd-1")
        nvd.run(NvdAdapter(response(8.0)), source, "nvd-2")

        assert db.scalar(select(func.count(RawObservation.id))) == 2
        assert db.scalar(select(func.count(CvssMetric.id))) == 2
        assert db.scalar(select(func.count(CweClassification.id))) == 2
        assert db.scalar(select(func.count(NvdReference.id))) == 2
        assert db.scalar(select(func.count(NvdApplicability.id))) == 2
        checkpoint = db.scalar(select(SourceSyncCheckpoint))
        assert checkpoint is not None
        assert checkpoint.processed_revision == "nvd-2"


def cwe_response(weaknesses: object, *, score: float = 7.5) -> dict:
    payload = response(score)
    payload["vulnerabilities"][0]["cve"]["weaknesses"] = weaknesses
    return payload


def engine_session():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    db = Session(engine)
    source = Source(key="nvd", name="NVD")
    vulnerability = Vulnerability(canonical_id="CVE-2026-1234")
    db.add_all([source, vulnerability])
    db.commit()
    return db, NvdEngine(db), source


def test_nvd_engine_deduplicates_repeated_cwe_descriptions() -> None:
    db, nvd, source = engine_session()
    weaknesses = [
        {
            "source": "nvd@nist.gov",
            "type": "Primary",
            "description": [{"lang": "en", "value": "CWE-79"}],
        },
        {
            "source": "cna@example.test",
            "type": "Secondary",
            "description": [
                {"lang": "en", "value": "CWE-79"},
                {"lang": "en", "value": "CWE-79"},
            ],
        },
    ]
    run = nvd.run(NvdAdapter(cwe_response(weaknesses)), source, "nvd-dedupe")

    assert run.status == "COMPLETED"
    rows = db.scalars(select(CweClassification)).all()
    assert [row.cwe_id for row in rows] == ["CWE-79"]
    observation = db.scalar(select(RawObservation))
    assert len(observation.payload["weaknesses"]) == 2
    assert len(observation.payload["weaknesses"][1]["description"]) == 2


def test_nvd_engine_keeps_distinct_cwe_identifiers() -> None:
    db, nvd, source = engine_session()
    weaknesses = [
        {
            "source": "nvd@nist.gov",
            "type": "Primary",
            "description": [
                {"lang": "en", "value": "CWE-79"},
                {"lang": "en", "value": "CWE-89"},
            ],
        },
        {
            "source": "nvd@nist.gov",
            "type": "Primary",
            "description": [{"lang": "en", "value": "CWE-89"}],
        },
    ]
    nvd.run(NvdAdapter(cwe_response(weaknesses)), source)

    rows = db.scalars(select(CweClassification).order_by(CweClassification.cwe_id)).all()
    assert [row.cwe_id for row in rows] == ["CWE-79", "CWE-89"]
    assert all(row.source_id == source.id for row in rows)


@pytest.mark.parametrize(
    ("first_lang", "second_lang"),
    [("es", "en"), ("en", "es")],
)
def test_nvd_engine_collapses_language_variants_to_one_identity(
    first_lang: str, second_lang: str
) -> None:
    db, nvd, source = engine_session()
    weaknesses = [
        {
            "source": "nvd@nist.gov",
            "type": "Primary",
            "description": [{"lang": first_lang, "value": "CWE-79"}],
        },
        {
            "source": "nvd@nist.gov",
            "type": "Primary",
            "description": [{"lang": second_lang, "value": "CWE-79"}],
        },
    ]
    nvd.run(NvdAdapter(cwe_response(weaknesses)), source)

    row = db.scalar(select(CweClassification))
    assert row is not None
    assert row.cwe_id == "CWE-79"
    assert row.language == "en"


@pytest.mark.parametrize(
    "weaknesses",
    [
        None,
        "not-a-list",
        [None, "bad", 42],
        [{"description": None}],
        [{"description": "CWE-79"}],
        [{"description": [None, "CWE-79", {"lang": "en"}]}],
        [{"description": [{"lang": "en", "value": "NVD-CWE-noinfo"}]}],
        [{"description": [{"lang": "en", "value": "CWE-79"}]}],
    ],
)
def test_nvd_engine_handles_incomplete_weakness_payloads(weaknesses: object) -> None:
    db, nvd, source = engine_session()
    run = nvd.run(NvdAdapter(cwe_response(weaknesses)), source)

    assert run.status == "COMPLETED"
    rows = db.scalars(select(CweClassification)).all()
    expected = 1 if weaknesses == [{"description": [{"lang": "en", "value": "CWE-79"}]}] else 0
    assert len(rows) == expected


def test_nvd_engine_reprocessing_same_cwe_payload_is_idempotent() -> None:
    db, nvd, source = engine_session()
    payload = cwe_response(
        [{"description": [{"lang": "en", "value": "CWE-79"}, {"lang": "en", "value": "CWE-79"}]}]
    )

    first = nvd.run(NvdAdapter(payload), source, "nvd-idempotent")
    second = nvd.run(NvdAdapter(payload), source, "nvd-idempotent")

    assert first.status == "COMPLETED"
    assert second.status == "COMPLETED"
    assert second.unchanged_count == 1
    assert second.accepted_count == 0
    assert db.scalar(select(func.count(RawObservation.id))) == 1
    assert db.scalar(select(func.count(CweClassification.id))) == 1


def test_nvd_engine_preserves_cwe_history_across_observations() -> None:
    db, nvd, source = engine_session()
    first = cwe_response([{"description": [{"lang": "en", "value": "CWE-79"}]}], score=7.5)
    second = cwe_response([{"description": [{"lang": "en", "value": "CWE-79"}]}], score=8.0)
    third = cwe_response(
        [
            {
                "description": [
                    {"lang": "en", "value": "CWE-79"},
                    {"lang": "en", "value": "CWE-89"},
                ]
            }
        ],
        score=8.5,
    )

    nvd.run(NvdAdapter(first), source, "nvd-history-1")
    nvd.run(NvdAdapter(second), source, "nvd-history-2")
    nvd.run(NvdAdapter(third), source, "nvd-history-3")

    assert db.scalar(select(func.count(RawObservation.id))) == 3
    rows = db.scalars(select(CweClassification).order_by(CweClassification.cwe_id)).all()
    assert [row.cwe_id for row in rows] == ["CWE-79", "CWE-79", "CWE-79", "CWE-89"]
    assert len({row.raw_observation_id for row in rows}) == 3
    assert all(row.source_id == source.id for row in rows)
