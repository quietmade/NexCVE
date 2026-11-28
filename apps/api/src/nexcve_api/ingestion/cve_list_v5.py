import hashlib
import json
import re
from collections.abc import Iterable, Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

from nexcve_api.ingestion.types import InvalidSourceRecord, RecordValidationError, SourceRecord

CVE_ID_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")
DEFAULT_SOURCE_REFERENCE = "https://github.com/CVEProject/cvelistV5"


def _parse_timestamp(value: Any) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise RecordValidationError("source timestamp must be an ISO-8601 string")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise RecordValidationError("source timestamp is not valid ISO-8601") from exc


def _required_metadata(payload: dict[str, Any]) -> dict[str, Any]:
    metadata = payload.get("cveMetadata")
    if not isinstance(metadata, dict):
        raise RecordValidationError("cveMetadata object is required")
    cve_id = metadata.get("cveId")
    if not isinstance(cve_id, str) or not CVE_ID_PATTERN.fullmatch(cve_id):
        raise RecordValidationError("cveMetadata.cveId is not a valid CVE identifier")
    if "state" not in metadata:
        raise RecordValidationError("cveMetadata.state is required")
    return metadata


class CveListV5Adapter:
    """Parse official CVE JSON 5 records without loading a dataset into memory."""

    source_key = "cve-list-v5"
    parser_name = "cve-list-v5"
    parser_version = "1.0.0"
    source_reference = DEFAULT_SOURCE_REFERENCE

    def __init__(
        self,
        records: Iterable[bytes | bytearray | str | dict[str, Any]],
        max_bytes: int = 2_000_000,
    ):
        self._records = records
        self.max_bytes = max_bytes

    def records(self) -> Iterator[SourceRecord]:
        for index, raw in enumerate(self._records):
            yield self.parse_record(raw, source_record_key=f"record-{index}")

    def records_with_errors(self) -> Iterator[SourceRecord | InvalidSourceRecord]:
        for index, raw in enumerate(self._records):
            key = f"record-{index}"
            payload = raw if isinstance(raw, dict) else None
            raw_payload = (
                raw.decode(errors="replace")
                if isinstance(raw, bytes | bytearray)
                else raw
                if isinstance(raw, str)
                else None
            )
            try:
                yield self.parse_record(raw, source_record_key=key)
            except RecordValidationError as exc:
                yield InvalidSourceRecord(
                    source_record_key=key,
                    payload=payload,
                    raw_payload=raw_payload,
                    reason=str(exc),
                )

    def parse_record(
        self,
        raw: bytes | bytearray | str | dict[str, Any],
        source_record_key: str | None = None,
    ) -> SourceRecord:
        if isinstance(raw, dict):
            payload = raw
            encoded = json.dumps(raw, separators=(",", ":"), sort_keys=True).encode()
        else:
            encoded = raw.encode() if isinstance(raw, str) else bytes(raw)
            if len(encoded) > self.max_bytes:
                raise RecordValidationError("source record exceeds the maximum size")
            try:
                decoded = json.loads(encoded)
            except json.JSONDecodeError as exc:
                raise RecordValidationError("source record is not valid JSON") from exc
            if not isinstance(decoded, dict):
                raise RecordValidationError("source record must be a JSON object")
            payload = decoded

        if len(encoded) > self.max_bytes:
            raise RecordValidationError("source record exceeds the maximum size")
        metadata = _required_metadata(payload)
        key = source_record_key or metadata["cveId"]
        return SourceRecord(
            source_record_key=key,
            payload=payload,
            cve_id=metadata["cveId"],
            source_reference=self.source_reference,
            source_published_at=_parse_timestamp(metadata.get("datePublished")),
            source_updated_at=_parse_timestamp(metadata.get("dateUpdated")),
        )

    def records_from_directory(self, root: Path) -> Iterator[SourceRecord]:
        for path in sorted(root.glob("cves/*/*/*.json")):
            yield self.parse_record(
                path.read_bytes(), source_record_key=str(path.relative_to(root))
            )

    @staticmethod
    def checksum(payload: dict[str, Any]) -> str:
        encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        return hashlib.sha256(encoded).hexdigest()
