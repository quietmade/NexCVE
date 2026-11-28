import csv
import re
from collections.abc import Iterator
from datetime import datetime
from typing import Any

from nexcve_api.ingestion.types import RecordValidationError, SourceRecord

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")


class EpssAdapter:
    source_key = "first-epss"
    parser_name = "first-epss"
    parser_version = "1.0.0"
    source_reference = "https://www.first.org/epss/"

    def __init__(self, payload: str | bytes, observed_at: datetime | None = None):
        self.payload = payload.decode() if isinstance(payload, bytes) else payload
        self.observed_at = observed_at

    def records(self) -> Iterator[SourceRecord]:
        reader = csv.DictReader(
            line for line in self.payload.splitlines() if not line.lstrip().startswith("#")
        )
        required = {"cve", "epss"}
        if not reader.fieldnames or not required.issubset({x.lower() for x in reader.fieldnames}):
            raise RecordValidationError("EPSS CSV requires cve and epss columns")
        for row in reader:
            normalized = {str(key).lower(): value for key, value in row.items()}
            cve_id = normalized.get("cve")
            if not isinstance(cve_id, str) or not CVE_PATTERN.fullmatch(cve_id):
                raise RecordValidationError("cve is not a valid CVE identifier")
            self._probability(normalized.get("epss"), "epss")
            if normalized.get("percentile") not in (None, ""):
                self._probability(normalized["percentile"], "percentile")
            score_date = normalized.get("date") or normalized.get("score_date")
            when = datetime.fromisoformat(score_date) if score_date else self.observed_at
            if when is None:
                raise RecordValidationError("EPSS observation date is required")
            yield SourceRecord(
                source_record_key=f"{cve_id}:{when.date().isoformat()}",
                payload={"cve": cve_id, **normalized},
                cve_id=cve_id,
                source_reference=self.source_reference,
                source_published_at=when,
                source_updated_at=when,
            )

    @staticmethod
    def _probability(value: Any, field: str) -> float:
        try:
            number = float(value)
        except (TypeError, ValueError) as exc:
            raise RecordValidationError(f"{field} must be numeric") from exc
        if not 0 <= number <= 1:
            raise RecordValidationError(f"{field} must be between 0 and 1")
        return number
