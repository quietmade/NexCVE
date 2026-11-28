from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol


class AdapterError(Exception):
    """Base class for source adapter failures."""


class TransientAdapterError(AdapterError):
    """A source failure that may succeed when retried."""


class PermanentAdapterError(AdapterError):
    """A source failure that should not be retried."""


class RecordValidationError(AdapterError):
    """A source record failed validation and belongs in quarantine."""


@dataclass(frozen=True)
class InvalidSourceRecord:
    source_record_key: str | None
    payload: dict[str, Any] | None
    raw_payload: str | None
    reason: str


@dataclass(frozen=True)
class SourceRecord:
    source_record_key: str
    payload: dict[str, Any]
    cve_id: str
    source_reference: str | None
    source_published_at: datetime | None
    source_updated_at: datetime | None


class SourceAdapter(Protocol):
    source_key: str
    parser_name: str
    parser_version: str

    def records(self) -> Iterator[SourceRecord]:
        """Yield records from the source in bounded, one-record-at-a-time form."""
        ...
