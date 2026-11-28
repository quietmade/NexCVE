import json

import pytest

from nexcve_api.ingestion.cve_list_v5 import CveListV5Adapter
from nexcve_api.ingestion.types import InvalidSourceRecord, RecordValidationError


def valid_record(cve_id: str = "CVE-2026-1234") -> dict:
    return {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.2",
        "cveMetadata": {
            "cveId": cve_id,
            "state": "PUBLISHED",
            "datePublished": "2026-01-02T03:04:05Z",
            "dateUpdated": "2026-01-03T03:04:05Z",
        },
        "containers": {"cna": {"descriptions": [{"lang": "en", "value": "Example"}]}},
    }


def test_adapter_parses_metadata_and_preserves_payload() -> None:
    payload = valid_record()
    record = CveListV5Adapter([payload]).parse_record(payload, "cves/2026/1234.json")

    assert record.cve_id == "CVE-2026-1234"
    assert record.source_record_key == "cves/2026/1234.json"
    assert record.payload == payload
    assert record.source_published_at is not None
    assert record.source_updated_at is not None
    assert len(CveListV5Adapter.checksum(payload)) == 64


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        (valid_record("not-a-cve"), "valid CVE identifier"),
        ({}, "cveMetadata object is required"),
        ({"cveMetadata": {"cveId": "CVE-2026-1234"}}, "state is required"),
    ],
)
def test_adapter_rejects_invalid_records(payload: dict, message: str) -> None:
    with pytest.raises(RecordValidationError, match=message):
        CveListV5Adapter([payload]).parse_record(payload)


def test_adapter_rejects_malformed_and_oversized_input() -> None:
    adapter = CveListV5Adapter([], max_bytes=10)

    with pytest.raises(RecordValidationError, match="valid JSON"):
        adapter.parse_record(b"{not-json")
    with pytest.raises(RecordValidationError, match="maximum size"):
        adapter.parse_record(json.dumps(valid_record()).encode())


def test_adapter_streams_invalid_records_as_quarantine_candidates() -> None:
    items = list(CveListV5Adapter([valid_record(), {"bad": True}]).records_with_errors())

    assert items[0].cve_id == "CVE-2026-1234"
    assert isinstance(items[1], InvalidSourceRecord)
    assert "cveMetadata" in items[1].reason
