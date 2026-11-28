import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from nexcve_api.ingestion.types import (
    RecordValidationError,
    SourceRecord,
    TransientAdapterError,
)

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _cve(value: Any) -> str:
    if not isinstance(value, str) or not CVE_PATTERN.fullmatch(value):
        raise RecordValidationError("NVD record has an invalid CVE identifier")
    return value


def _timestamp(value: Any) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise RecordValidationError("NVD timestamp must be a string")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise RecordValidationError("NVD timestamp is invalid") from exc


class NvdAdapter:
    source_key = "nvd"
    parser_name = "nvd-api-2.0"
    parser_version = "1.0.0"
    source_reference = NVD_API_URL

    def __init__(self, response: dict[str, Any] | str | bytes):
        self.response = response

    def records(self) -> Iterator[SourceRecord]:
        payload = self._decode()
        vulnerabilities = payload.get("vulnerabilities")
        if not isinstance(vulnerabilities, list):
            raise RecordValidationError("NVD response vulnerabilities list is required")
        for item in vulnerabilities:
            if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
                raise RecordValidationError("NVD vulnerability item is invalid")
            cve = item["cve"]
            cve_id = _cve(cve.get("id"))
            yield SourceRecord(
                source_record_key=cve_id,
                payload=cve,
                cve_id=cve_id,
                source_reference=self.source_reference,
                source_published_at=_timestamp(cve.get("published")),
                source_updated_at=_timestamp(cve.get("lastModified")),
            )

    def _decode(self) -> dict[str, Any]:
        if isinstance(self.response, dict):
            return self.response
        try:
            value = json.loads(self.response)
        except (json.JSONDecodeError, TypeError) as exc:
            raise RecordValidationError("NVD response is not valid JSON") from exc
        if not isinstance(value, dict):
            raise RecordValidationError("NVD response must be a JSON object")
        return value


@dataclass(frozen=True)
class NvdPage:
    payload: dict[str, Any]
    start_index: int
    results_per_page: int


class NvdApiClient:
    def __init__(
        self,
        base_url: str = NVD_API_URL,
        api_key: str | None = None,
        timeout: float = 30,
        max_retries: int = 3,
        sleep=time.sleep,
    ):
        self.base_url = base_url
        self.api_key = api_key if api_key is not None else os.getenv("NVD_API_KEY")
        self.timeout = timeout
        self.max_retries = max_retries
        self.sleep = sleep

    def fetch_page(
        self,
        start_index: int = 0,
        results_per_page: int = 2000,
        last_mod_start_date: datetime | None = None,
        last_mod_end_date: datetime | None = None,
    ) -> NvdPage:
        params = {"startIndex": start_index, "resultsPerPage": results_per_page}
        if last_mod_start_date:
            params["lastModStartDate"] = last_mod_start_date.isoformat().replace("+00:00", "Z")
        if last_mod_end_date:
            params["lastModEndDate"] = last_mod_end_date.isoformat().replace("+00:00", "Z")
        request = urllib.request.Request(
            f"{self.base_url}?{urllib.parse.urlencode(params)}",
            headers={"apiKey": self.api_key} if self.api_key else {},
        )
        for attempt in range(self.max_retries + 1):
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    payload = json.load(response)
                if not isinstance(payload, dict):
                    raise RecordValidationError("NVD API response must be a JSON object")
                return NvdPage(
                    payload,
                    int(payload.get("startIndex", start_index)),
                    int(payload.get("resultsPerPage", results_per_page)),
                )
            except urllib.error.HTTPError as exc:
                if exc.code not in (429, 500, 502, 503, 504) or attempt == self.max_retries:
                    raise RecordValidationError(
                        f"NVD API request failed with HTTP {exc.code}"
                    ) from exc
            except (urllib.error.URLError, TimeoutError) as exc:
                if attempt == self.max_retries:
                    raise TransientAdapterError("NVD API request retries exhausted") from exc
            self.sleep(min(2**attempt, 30))
        raise TransientAdapterError("NVD API request retries exhausted")

    def pages(self, **kwargs: Any) -> Iterator[NvdPage]:
        start = 0
        while True:
            page = self.fetch_page(start_index=start, **kwargs)
            yield page
            records = page.payload.get("vulnerabilities", [])
            if not records or start + len(records) >= int(
                page.payload.get("totalResults", start + len(records))
            ):
                break
            start += len(records)
