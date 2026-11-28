from collections.abc import Iterator

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from nexcve_api.db.base import Base, Vulnerability
from nexcve_api.db.session import get_session
from nexcve_api.main import app


def test_public_routes_and_openapi_contract() -> None:
    paths = app.openapi()["paths"]
    assert "/v1/vulnerabilities/{cve_id}" in paths
    assert "/v1/vulnerabilities" in paths
    assert "/v1/vulnerabilities/{cve_id}/cvss" in paths
    assert paths["/v1/vulnerabilities"]["get"]["responses"]["200"]["content"]["application/json"][
        "schema"
    ]["$ref"].endswith("/Page")


def test_unknown_public_cve_uses_error_envelope() -> None:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)

    def session() -> Iterator[Session]:
        with Session(engine) as value:
            yield value

    app.dependency_overrides[get_session] = session
    try:
        response = TestClient(app).get("/v1/vulnerabilities/CVE-2099-9999")
        assert response.status_code == 404
        assert response.json()["detail"]["code"] == "not_found"
    finally:
        app.dependency_overrides.clear()


def test_invalid_pagination_is_rejected() -> None:
    response = TestClient(app).get("/v1/vulnerabilities?page=0")
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


def test_collection_supports_keyword_search_and_pagination() -> None:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        session.add_all(
            [
                Vulnerability(
                    canonical_id="CVE-2026-0001",
                    description="Example database vulnerability",
                ),
                Vulnerability(
                    canonical_id="CVE-2026-0002",
                    description="Unrelated issue",
                ),
            ]
        )
        session.commit()

    def session() -> Iterator[Session]:
        with Session(engine) as value:
            yield value

    app.dependency_overrides[get_session] = session
    try:
        response = TestClient(app).get(
            "/v1/vulnerabilities?q=DATABASE&page=1&page_size=1&sort=cve_id"
        )
        assert response.status_code == 200
        assert response.json()["total"] == 1
        assert response.json()["items"][0]["cve_id"] == "CVE-2026-0001"
    finally:
        app.dependency_overrides.clear()
