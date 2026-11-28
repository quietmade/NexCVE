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
