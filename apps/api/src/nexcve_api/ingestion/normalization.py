from collections.abc import Iterator
from typing import Any


def normalized_fields(payload: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    metadata = payload.get("cveMetadata", {})
    if isinstance(metadata, dict):
        for field in (
            "cveId",
            "state",
            "assignerOrgId",
            "assignerShortName",
            "dateReserved",
            "datePublished",
            "dateUpdated",
        ):
            if field in metadata:
                yield f"cveMetadata.{field}", {"value": metadata[field], "container": "cveMetadata"}
    containers = payload.get("containers")
    if not isinstance(containers, dict):
        return
    for container_name, container in containers.items():
        if not isinstance(container, dict):
            continue
        descriptions = container.get("descriptions")
        if isinstance(descriptions, list):
            for index, description in enumerate(descriptions):
                if isinstance(description, dict) and "value" in description:
                    yield (
                        f"containers.{container_name}.descriptions.{index}",
                        {"value": description, "container": container_name},
                    )
        references = container.get("references")
        if isinstance(references, list):
            for index, reference in enumerate(references):
                if isinstance(reference, dict) and "url" in reference:
                    yield (
                        f"containers.{container_name}.references.{index}",
                        {"value": reference, "container": container_name},
                    )
