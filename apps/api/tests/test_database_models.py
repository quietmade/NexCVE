from sqlalchemy import create_engine, event, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from nexcve_api.db.base import Base, Source, Vulnerability


def sqlite_engine():
    engine = create_engine("sqlite:///:memory:")

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(dbapi_connection, _connection_record):
        dbapi_connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)
    return engine


def test_initial_schema_contains_required_tables() -> None:
    engine = sqlite_engine()
    tables = set(inspect(engine).get_table_names())

    assert {
        "sources",
        "ingestion_runs",
        "raw_observations",
        "assertions",
        "assertion_versions",
        "vulnerabilities",
        "cve_identifiers",
        "products",
        "product_versions",
        "affected_products",
        "cvss_metrics",
        "cwe_classifications",
        "kev_records",
        "epss_observations",
        "normalized_revisions",
        "revision_assertions",
    }.issubset(tables)


def test_canonical_vulnerability_id_is_unique() -> None:
    engine = sqlite_engine()
    with Session(engine) as session:
        session.add_all(
            [
                Vulnerability(canonical_id="CVE-2099-0001"),
                Vulnerability(canonical_id="CVE-2099-0001"),
            ]
        )
        try:
            session.commit()
        except IntegrityError:
            session.rollback()
        else:
            raise AssertionError("duplicate canonical IDs must be rejected")


def test_source_key_is_unique() -> None:
    engine = sqlite_engine()
    with Session(engine) as session:
        session.add_all(
            [
                Source(key="nvd", name="NVD"),
                Source(key="nvd", name="Duplicate NVD"),
            ]
        )
        try:
            session.commit()
        except IntegrityError:
            session.rollback()
        else:
            raise AssertionError("duplicate source keys must be rejected")
