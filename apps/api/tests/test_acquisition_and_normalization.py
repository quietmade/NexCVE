from pathlib import Path

import pytest

from nexcve_api.ingestion.acquisition import CveListAcquirer
from nexcve_api.ingestion.normalization import normalized_fields
from nexcve_api.ingestion.types import PermanentAdapterError


def test_local_checkout_discovery_and_revision(tmp_path: Path) -> None:
    checkout = tmp_path / "cvelist"
    (checkout / "cves").mkdir(parents=True)

    result = CveListAcquirer(checkout).discover_local()

    assert result.checkout == checkout
    assert result.revision == "local"
    assert result.outcome == "LOCAL"


def test_invalid_checkout_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(PermanentAdapterError, match="cves directory"):
        CveListAcquirer(tmp_path / "missing").discover_local()


def test_remote_sync_is_disabled_by_default(tmp_path: Path) -> None:
    checkout = tmp_path / "cvelist"
    (checkout / "cves").mkdir(parents=True)

    result = CveListAcquirer(checkout).synchronize()

    assert result.outcome == "LOCAL"


def test_normalization_preserves_languages_containers_and_reference_tags() -> None:
    payload = {
        "cveMetadata": {
            "cveId": "CVE-2026-1234",
            "state": "PUBLISHED",
            "assignerOrgId": "org",
            "dateReserved": "2026-01-01T00:00:00Z",
            "datePublished": "2026-01-02T00:00:00Z",
        },
        "containers": {
            "cna": {
                "descriptions": [
                    {"lang": "en", "value": "English"},
                    {"lang": "fr", "value": "Français"},
                ],
                "references": [{"url": "https://example.test", "tags": ["vendor-advisory"]}],
            },
            "adp": {"descriptions": [{"lang": "en", "value": "ADP text"}]},
        },
    }

    fields = dict(normalized_fields(payload))

    assert fields["cveMetadata.dateReserved"]["value"].startswith("2026")
    assert fields["containers.cna.descriptions.1"]["value"]["lang"] == "fr"
    assert fields["containers.cna.references.0"]["value"]["tags"] == ["vendor-advisory"]
    assert fields["containers.adp.descriptions.0"]["container"] == "adp"
