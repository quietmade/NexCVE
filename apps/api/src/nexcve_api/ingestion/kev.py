import json
import re
from collections.abc import Iterator
from datetime import date, datetime
from typing import Any

from nexcve_api.ingestion.types import RecordValidationError, SourceRecord

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _date(value: Any, field: str) -> datetime:
    if not isinstance(value, str):
        raise RecordValidationError(f"{field} is required")
    try:
        return datetime.combine(date.fromisoformat(value), datetime.min.time())
    except ValueError as exc:
        raise RecordValidationError(f"{field} is not a valid date") from exc


class KevAdapter:
    source_key = "cisa-kev"
    parser_name = "cisa-kev"
    parser_version = "1.0.0"
    source_reference = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"

    def __init__(self, payload: dict[str, Any] | str | bytes):
        self.payload = payload

    def records(self) -> Iterator[SourceRecord]:
        payload = self._decode()
        entries = payload.get("vulnerabilities")
        if not isinstance(entries, list):
            raise RecordValidationError("vulnerabilities list is required")
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict):
                raise RecordValidationError(f"vulnerabilities[{index}] must be an object")
            cve_id = entry.get("cveID")
            if not isinstance(cve_id, str) or not CVE_PATTERN.fullmatch(cve_id):
                raise RecordValidationError("cveID is not a valid CVE identifier")
            yield SourceRecord(
                source_record_key=cve_id,
                payload={**entry, "_catalogVersion": payload.get("catalogVersion")},
                cve_id=cve_id,
                source_reference=self.source_reference,
                source_published_at=_date(entry["dateAdded"], "dateAdded"),
                source_updated_at=None,
            )

    def _decode(self) -> dict[str, Any]:
        value = self.payload
        if isinstance(value, dict):
            return value
        try:
            decoded = json.loads(value)
        except (json.JSONDecodeError, TypeError) as exc:
            raise RecordValidationError("KEV catalog is not valid JSON") from exc
        if not isinstance(decoded, dict):
            raise RecordValidationError("KEV catalog must be a JSON object")
        return decoded
