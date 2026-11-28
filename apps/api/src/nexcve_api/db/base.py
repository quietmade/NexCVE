from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import JSON, Uuid


class Base(DeclarativeBase):
    type_annotation_map = {
        dict[str, Any]: JSON().with_variant(JSONB, "postgresql"),
    }


JSON_VALUE_TYPE = JSON().with_variant(JSONB, "postgresql")


def utc_now() -> datetime:
    return datetime.now(UTC)


def new_uuid() -> UUID:
    return uuid4()


class Timestamped:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )


class Source(Timestamped, Base):
    __tablename__ = "sources"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    key: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    base_url: Mapped[str | None] = mapped_column(String(2048))
    terms_url: Mapped[str | None] = mapped_column(String(2048))
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    ingestion_runs: Mapped[list["IngestionRun"]] = relationship(back_populates="source")
    observations: Mapped[list["RawObservation"]] = relationship(back_populates="source")
    assertions: Mapped[list["Assertion"]] = relationship(back_populates="source")


class ParserVersion(Base):
    __tablename__ = "parser_versions"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    version: Mapped[str] = mapped_column(String(100), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    __table_args__ = (UniqueConstraint("name", "version", name="uq_parser_versions_name_version"),)


class IngestionRun(Base):
    __tablename__ = "ingestion_runs"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    source_id: Mapped[UUID] = mapped_column(ForeignKey("sources.id"), nullable=False)
    parser_version_id: Mapped[UUID | None] = mapped_column(ForeignKey("parser_versions.id"))
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    checkpoint: Mapped[dict[str, Any] | None] = mapped_column(JSON_VALUE_TYPE)
    error_class: Mapped[str | None] = mapped_column(String(100))
    error_message: Mapped[str | None] = mapped_column(Text)
    attempt: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    processed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    accepted_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    rejected_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unchanged_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    source: Mapped[Source] = relationship(back_populates="ingestion_runs")
    parser_version: Mapped[ParserVersion | None] = relationship()
    observations: Mapped[list["RawObservation"]] = relationship(back_populates="ingestion_run")


class SourceSyncCheckpoint(Base):
    __tablename__ = "source_sync_checkpoints"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    source_id: Mapped[UUID] = mapped_column(ForeignKey("sources.id"), nullable=False)
    source_revision: Mapped[str | None] = mapped_column(String(255))
    acquired_revision: Mapped[str | None] = mapped_column(String(255))
    processed_revision: Mapped[str | None] = mapped_column(String(255))
    acquisition_status: Mapped[str] = mapped_column(String(30), nullable=False, default="PENDING")
    processing_status: Mapped[str] = mapped_column(String(30), nullable=False, default="PENDING")
    last_run_id: Mapped[UUID | None] = mapped_column(ForeignKey("ingestion_runs.id"))
    last_error: Mapped[str | None] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    source: Mapped[Source] = relationship()
    last_run: Mapped[IngestionRun | None] = relationship()

    __table_args__ = (
        UniqueConstraint("source_id", name="uq_source_sync_checkpoint_source"),
        Index("ix_source_sync_checkpoint_status", "source_id", "processing_status"),
    )


class RawObservation(Base):
    __tablename__ = "raw_observations"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    source_id: Mapped[UUID] = mapped_column(ForeignKey("sources.id"), nullable=False)
    ingestion_run_id: Mapped[UUID] = mapped_column(ForeignKey("ingestion_runs.id"), nullable=False)
    source_record_key: Mapped[str] = mapped_column(String(512), nullable=False)
    retrieved_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    source_published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    source_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    response_status: Mapped[int | None] = mapped_column(Integer)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    retention_classification: Mapped[str | None] = mapped_column(String(50))
    payload: Mapped[dict[str, Any] | None] = mapped_column(JSON_VALUE_TYPE)
    evidence_uri: Mapped[str | None] = mapped_column(String(2048))
    disappeared: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    source: Mapped[Source] = relationship(back_populates="observations")
    ingestion_run: Mapped[IngestionRun] = relationship(back_populates="observations")
    assertions: Mapped[list["Assertion"]] = relationship(back_populates="observation")

    __table_args__ = (
        UniqueConstraint(
            "source_id", "source_record_key", "content_sha256", name="uq_observation_content"
        ),
        Index("ix_raw_observations_source_record", "source_id", "source_record_key"),
    )


class QuarantineRecord(Base):
    __tablename__ = "quarantine_records"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    source_id: Mapped[UUID] = mapped_column(ForeignKey("sources.id"), nullable=False)
    ingestion_run_id: Mapped[UUID] = mapped_column(ForeignKey("ingestion_runs.id"), nullable=False)
    parser_version_id: Mapped[UUID | None] = mapped_column(ForeignKey("parser_versions.id"))
    source_record_key: Mapped[str | None] = mapped_column(String(512))
    content_sha256: Mapped[str | None] = mapped_column(String(64))
    payload: Mapped[dict[str, Any] | None] = mapped_column(JSON_VALUE_TYPE)
    raw_payload: Mapped[str | None] = mapped_column(Text)
    evidence_uri: Mapped[str | None] = mapped_column(String(2048))
    error_class: Mapped[str] = mapped_column(String(100), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    quarantined_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    source: Mapped[Source] = relationship()
    ingestion_run: Mapped[IngestionRun] = relationship()
    parser_version: Mapped[ParserVersion | None] = relationship()

    __table_args__ = (
        Index("ix_quarantine_records_run", "ingestion_run_id"),
        Index("ix_quarantine_records_source_key", "source_id", "source_record_key"),
    )


class Vulnerability(Timestamped, Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    canonical_id: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lifecycle_status: Mapped[str | None] = mapped_column(String(30))

    identifiers: Mapped[list["CveIdentifier"]] = relationship(back_populates="vulnerability")
    assertions: Mapped[list["Assertion"]] = relationship(back_populates="vulnerability")
    revisions: Mapped[list["NormalizedRevision"]] = relationship(back_populates="vulnerability")
    products: Mapped[list["AffectedProduct"]] = relationship(back_populates="vulnerability")
    cvss_metrics: Mapped[list["CvssMetric"]] = relationship(back_populates="vulnerability")
    cwe_classifications: Mapped[list["CweClassification"]] = relationship(
        back_populates="vulnerability"
    )
    kev_records: Mapped[list["KevRecord"]] = relationship(back_populates="vulnerability")
    epss_observations: Mapped[list["EpssObservation"]] = relationship(
        back_populates="vulnerability"
    )
    remediation_references: Mapped[list["RemediationReference"]] = relationship(
        back_populates="vulnerability"
    )
    timeline_events: Mapped[list["TimelineEvent"]] = relationship(back_populates="vulnerability")


class CveIdentifier(Base):
    __tablename__ = "cve_identifiers"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    vulnerability_id: Mapped[UUID] = mapped_column(ForeignKey("vulnerabilities.id"), nullable=False)
    source_id: Mapped[UUID | None] = mapped_column(ForeignKey("sources.id"))
    identifier: Mapped[str] = mapped_column(String(100), nullable=False)
    identifier_type: Mapped[str] = mapped_column(String(30), nullable=False, default="cve")

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="identifiers")

    __table_args__ = (UniqueConstraint("source_id", "identifier", name="uq_cve_identifier_source"),)


class Vendor(Base):
    __tablename__ = "vendors"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    canonical_name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    source_name: Mapped[str | None] = mapped_column(String(255))

    products: Mapped[list["Product"]] = relationship(back_populates="vendor")


class Product(Base):
    __tablename__ = "products"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    vendor_id: Mapped[UUID | None] = mapped_column(ForeignKey("vendors.id"))
    canonical_name: Mapped[str] = mapped_column(String(255), nullable=False)
    ecosystem: Mapped[str | None] = mapped_column(String(100))

    vendor: Mapped[Vendor | None] = relationship(back_populates="products")
    versions: Mapped[list["ProductVersion"]] = relationship(back_populates="product")
    affected_vulnerabilities: Mapped[list["AffectedProduct"]] = relationship(
        back_populates="product"
    )

    __table_args__ = (
        UniqueConstraint("vendor_id", "canonical_name", name="uq_product_vendor_name"),
    )


class ProductVersion(Base):
    __tablename__ = "product_versions"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    product_id: Mapped[UUID] = mapped_column(ForeignKey("products.id"), nullable=False)
    version: Mapped[str] = mapped_column(String(255), nullable=False)
    normalized_version: Mapped[str | None] = mapped_column(String(255))

    product: Mapped[Product] = relationship(back_populates="versions")
    affected_vulnerabilities: Mapped[list["AffectedProduct"]] = relationship(
        back_populates="product_version"
    )

    __table_args__ = (UniqueConstraint("product_id", "version", name="uq_product_version"),)


class AffectedProduct(Base):
    __tablename__ = "affected_products"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    vulnerability_id: Mapped[UUID] = mapped_column(ForeignKey("vulnerabilities.id"), nullable=False)
    product_id: Mapped[UUID] = mapped_column(ForeignKey("products.id"), nullable=False)
    product_version_id: Mapped[UUID | None] = mapped_column(ForeignKey("product_versions.id"))
    version_start: Mapped[str | None] = mapped_column(String(255))
    version_end: Mapped[str | None] = mapped_column(String(255))
    version_start_inclusive: Mapped[bool | None] = mapped_column(Boolean)
    version_end_inclusive: Mapped[bool | None] = mapped_column(Boolean)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="affected")

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="products")
    product: Mapped[Product] = relationship(back_populates="affected_vulnerabilities")
    product_version: Mapped[ProductVersion | None] = relationship(
        back_populates="affected_vulnerabilities"
    )
    provenance: Mapped[list["Assertion"]] = relationship(
        primaryjoin=(
            "and_(foreign(Assertion.target_id) == AffectedProduct.id, "
            "Assertion.target_type == 'affected_product')"
        ),
        viewonly=True,
    )

    __table_args__ = (Index("ix_affected_products_vulnerability", "vulnerability_id"),)


class Assertion(Base):
    __tablename__ = "assertions"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    source_id: Mapped[UUID] = mapped_column(ForeignKey("sources.id"), nullable=False)
    observation_id: Mapped[UUID | None] = mapped_column(ForeignKey("raw_observations.id"))
    vulnerability_id: Mapped[UUID | None] = mapped_column(ForeignKey("vulnerabilities.id"))
    target_type: Mapped[str] = mapped_column(String(50), nullable=False)
    target_id: Mapped[UUID | None] = mapped_column(Uuid)
    target_field: Mapped[str | None] = mapped_column(String(255))
    scope: Mapped[str] = mapped_column(String(20), nullable=False)
    assertion_key: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="reported")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    source: Mapped[Source] = relationship(back_populates="assertions")
    observation: Mapped[RawObservation | None] = relationship(back_populates="assertions")
    vulnerability: Mapped[Vulnerability | None] = relationship(back_populates="assertions")
    versions: Mapped[list["AssertionVersion"]] = relationship(
        back_populates="assertion", cascade="all, delete-orphan"
    )

    __table_args__ = (
        Index("ix_assertions_target", "target_type", "target_id", "target_field"),
        Index("ix_assertions_source_key", "source_id", "assertion_key"),
    )


class AssertionVersion(Base):
    __tablename__ = "assertion_versions"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    assertion_id: Mapped[UUID] = mapped_column(ForeignKey("assertions.id"), nullable=False)
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    value: Mapped[dict[str, Any]] = mapped_column(JSON_VALUE_TYPE, nullable=False)
    source_effective_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    supersedes_version_id: Mapped[UUID | None] = mapped_column(ForeignKey("assertion_versions.id"))
    correction_reason: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="reported")

    assertion: Mapped[Assertion] = relationship(
        back_populates="versions", foreign_keys=[assertion_id]
    )
    supersedes: Mapped["AssertionVersion | None"] = relationship(
        remote_side=[id], foreign_keys=[supersedes_version_id]
    )

    __table_args__ = (
        UniqueConstraint("assertion_id", "version_number", name="uq_assertion_version_number"),
        Index("ix_assertion_versions_effective", "assertion_id", "source_effective_at"),
    )


class NormalizedRevision(Base):
    __tablename__ = "normalized_revisions"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    vulnerability_id: Mapped[UUID] = mapped_column(ForeignKey("vulnerabilities.id"), nullable=False)
    revision_number: Mapped[int] = mapped_column(Integer, nullable=False)
    parser_version_id: Mapped[UUID | None] = mapped_column(ForeignKey("parser_versions.id"))
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    snapshot: Mapped[dict[str, Any] | None] = mapped_column(JSON_VALUE_TYPE)

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="revisions")
    parser_version: Mapped[ParserVersion | None] = relationship()
    assertion_versions: Mapped[list["RevisionAssertion"]] = relationship(
        back_populates="revision", cascade="all, delete-orphan"
    )

    __table_args__ = (
        UniqueConstraint("vulnerability_id", "revision_number", name="uq_revision_number"),
        Index("ix_normalized_revisions_current", "vulnerability_id", "is_current"),
    )


class RevisionAssertion(Base):
    __tablename__ = "revision_assertions"

    revision_id: Mapped[UUID] = mapped_column(
        ForeignKey("normalized_revisions.id"), primary_key=True
    )
    assertion_version_id: Mapped[UUID] = mapped_column(
        ForeignKey("assertion_versions.id"), primary_key=True
    )

    revision: Mapped[NormalizedRevision] = relationship(back_populates="assertion_versions")
    assertion_version: Mapped[AssertionVersion] = relationship()


class CvssMetric(Base):
    __tablename__ = "cvss_metrics"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    vulnerability_id: Mapped[UUID] = mapped_column(ForeignKey("vulnerabilities.id"), nullable=False)
    source_id: Mapped[UUID | None] = mapped_column(ForeignKey("sources.id"))
    raw_observation_id: Mapped[UUID | None] = mapped_column(ForeignKey("raw_observations.id"))
    version: Mapped[str] = mapped_column(String(20), nullable=False)
    vector: Mapped[str | None] = mapped_column(String(255))
    base_score: Mapped[float | None] = mapped_column(Numeric(4, 2))
    severity: Mapped[str | None] = mapped_column(String(20))
    exploitability_score: Mapped[float | None] = mapped_column(Numeric(5, 2))
    impact_score: Mapped[float | None] = mapped_column(Numeric(5, 2))
    metric_type: Mapped[str | None] = mapped_column(String(50))
    assessment_source: Mapped[str | None] = mapped_column(String(255))
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="cvss_metrics")


class CweClassification(Base):
    __tablename__ = "cwe_classifications"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    vulnerability_id: Mapped[UUID] = mapped_column(ForeignKey("vulnerabilities.id"), nullable=False)
    source_id: Mapped[UUID | None] = mapped_column(ForeignKey("sources.id"))
    raw_observation_id: Mapped[UUID | None] = mapped_column(ForeignKey("raw_observations.id"))
    cwe_id: Mapped[str] = mapped_column(String(50), nullable=False)
    name: Mapped[str | None] = mapped_column(String(255))
    language: Mapped[str | None] = mapped_column(String(20))
    description: Mapped[str | None] = mapped_column(Text)

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="cwe_classifications")

    __table_args__ = (
        UniqueConstraint(
            "vulnerability_id",
            "cwe_id",
            "source_id",
            "raw_observation_id",
            name="uq_vulnerability_cwe_source_observation",
        ),
    )


class KevRecord(Base):
    __tablename__ = "kev_records"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    vulnerability_id: Mapped[UUID] = mapped_column(ForeignKey("vulnerabilities.id"), nullable=False)
    source_id: Mapped[UUID] = mapped_column(ForeignKey("sources.id"), nullable=False)
    observation_id: Mapped[UUID | None] = mapped_column(ForeignKey("raw_observations.id"))
    vulnerability_name: Mapped[str | None] = mapped_column(String(500))
    short_description: Mapped[str | None] = mapped_column(Text)
    known_ransomware_campaign_use: Mapped[str | None] = mapped_column(String(30))
    forensic_triage: Mapped[str | None] = mapped_column(String(30))
    notes: Mapped[str | None] = mapped_column(Text)
    date_added: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    vendor_project: Mapped[str | None] = mapped_column(String(255))
    product: Mapped[str | None] = mapped_column(String(255))
    required_action: Mapped[str | None] = mapped_column(Text)
    catalog_version: Mapped[str | None] = mapped_column(String(100))

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="kev_records")
    observation: Mapped[RawObservation | None] = relationship()

    __table_args__ = (
        UniqueConstraint(
            "source_id",
            "vulnerability_id",
            "observation_id",
            name="uq_kev_source_vulnerability_observation",
        ),
    )


class EpssObservation(Base):
    __tablename__ = "epss_observations"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    vulnerability_id: Mapped[UUID] = mapped_column(ForeignKey("vulnerabilities.id"), nullable=False)
    source_id: Mapped[UUID] = mapped_column(ForeignKey("sources.id"), nullable=False)
    raw_observation_id: Mapped[UUID | None] = mapped_column(ForeignKey("raw_observations.id"))
    score: Mapped[float] = mapped_column(Numeric(8, 7), nullable=False)
    percentile: Mapped[float | None] = mapped_column(Numeric(8, 7))
    score_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="epss_observations")

    __table_args__ = (
        UniqueConstraint(
            "source_id",
            "vulnerability_id",
            "score_at",
            "score",
            "percentile",
            name="uq_epss_observation",
        ),
    )


class NvdApplicability(Base):
    __tablename__ = "nvd_applicabilities"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    vulnerability_id: Mapped[UUID] = mapped_column(ForeignKey("vulnerabilities.id"), nullable=False)
    source_id: Mapped[UUID] = mapped_column(ForeignKey("sources.id"), nullable=False)
    raw_observation_id: Mapped[UUID | None] = mapped_column(ForeignKey("raw_observations.id"))
    configuration_id: Mapped[str | None] = mapped_column(String(255))
    match_criteria_id: Mapped[str | None] = mapped_column(String(255))
    cpe_name: Mapped[str | None] = mapped_column(String(2048))
    vulnerable: Mapped[bool | None] = mapped_column(Boolean)
    version_start_including: Mapped[str | None] = mapped_column(String(255))
    version_start_excluding: Mapped[str | None] = mapped_column(String(255))
    version_end_including: Mapped[str | None] = mapped_column(String(255))
    version_end_excluding: Mapped[str | None] = mapped_column(String(255))
    tree: Mapped[dict[str, Any]] = mapped_column(JSON_VALUE_TYPE, nullable=False)

    vulnerability: Mapped[Vulnerability] = relationship()

    __table_args__ = (
        Index("ix_nvd_applicabilities_vulnerability", "vulnerability_id"),
        Index("ix_nvd_applicabilities_criteria", "match_criteria_id"),
    )


class NvdReference(Base):
    __tablename__ = "nvd_references"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    vulnerability_id: Mapped[UUID] = mapped_column(ForeignKey("vulnerabilities.id"), nullable=False)
    source_id: Mapped[UUID] = mapped_column(ForeignKey("sources.id"), nullable=False)
    raw_observation_id: Mapped[UUID | None] = mapped_column(ForeignKey("raw_observations.id"))
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    source_name: Mapped[str | None] = mapped_column(String(255))
    tags: Mapped[list[str] | None] = mapped_column(JSON_VALUE_TYPE)

    vulnerability: Mapped[Vulnerability] = relationship()

    __table_args__ = (Index("ix_nvd_references_vulnerability", "vulnerability_id"),)


class RemediationReference(Base):
    __tablename__ = "remediation_references"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    vulnerability_id: Mapped[UUID] = mapped_column(ForeignKey("vulnerabilities.id"), nullable=False)
    source_id: Mapped[UUID | None] = mapped_column(ForeignKey("sources.id"))
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    reference_type: Mapped[str | None] = mapped_column(String(50))
    fixed_version: Mapped[str | None] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text)

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="remediation_references")
    __table_args__ = (
        UniqueConstraint("vulnerability_id", "url", name="uq_remediation_vulnerability_url"),
    )


class TimelineEvent(Base):
    __tablename__ = "timeline_events"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    vulnerability_id: Mapped[UUID] = mapped_column(ForeignKey("vulnerabilities.id"), nullable=False)
    source_id: Mapped[UUID | None] = mapped_column(ForeignKey("sources.id"))
    raw_observation_id: Mapped[UUID | None] = mapped_column(ForeignKey("raw_observations.id"))
    event_key: Mapped[str | None] = mapped_column(String(255))
    event_type: Mapped[str] = mapped_column(String(50), nullable=False)
    event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=utc_now)
    date_precision: Mapped[str | None] = mapped_column(String(20))
    timezone: Mapped[str | None] = mapped_column(String(50))
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="unknown")
    evidence_uri: Mapped[str | None] = mapped_column(String(2048))
    payload: Mapped[dict[str, Any] | None] = mapped_column(JSON_VALUE_TYPE)

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="timeline_events")

    __table_args__ = (
        UniqueConstraint("vulnerability_id", "event_key", name="uq_timeline_event_key"),
        Index("ix_timeline_events_vulnerability_time", "vulnerability_id", "event_at"),
    )


ALL_MODELS: tuple[type[Base], ...] = (
    Source,
    ParserVersion,
    IngestionRun,
    SourceSyncCheckpoint,
    RawObservation,
    QuarantineRecord,
    Vulnerability,
    CveIdentifier,
    Vendor,
    Product,
    ProductVersion,
    AffectedProduct,
    Assertion,
    AssertionVersion,
    NormalizedRevision,
    RevisionAssertion,
    CvssMetric,
    CweClassification,
    NvdApplicability,
    NvdReference,
    KevRecord,
    EpssObservation,
    RemediationReference,
    TimelineEvent,
)
