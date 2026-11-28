# Database Design

**Status:** Implemented logical MVP foundation  
**Purpose:** Define canonical entities and the practical historical evidence model used by SQLAlchemy and Alembic.

The implementation is append-oriented for evidence and revisions, but is not
full event sourcing. Models live under `apps/api/src/nexcve_api/db/` and the
initial migration lives under `apps/api/migrations/`.

## MVP entities
Data sources; source connectors; ingestion runs; raw source observations; quarantine records; parser versions; vulnerabilities; source-scoped identifiers; CVSS metrics; CWE weaknesses; vendors/products; affected version ranges; patches/remediation references; timeline events; source assertions; assertion versions; normalized revisions; freshness records.

Deferred entities: news articles, researchers, and graph-specific projections.

## Relationships
A vulnerability has many source-scoped identifiers, metrics, affected-version links, remediation links, timeline events, assertions, and revisions. Vendors own products; products have affected-version and remediation links. A source produces ingestion runs and raw observations. An observation produces one or more assertions. Assertions attach to a field or relationship and may have many versions. A normalized revision is generated from the assertion set and records the input assertions/parser version. All many-to-many links use explicit junction entities so the relationship itself can carry provenance, confidence, and status.

## Temporal and evidence model
Discovery, vendor notification, public disclosure, CVE publication, patch release, and first known exploitation are separate typed events with date precision, timezone where applicable, evidence, and verification. Never derive or invent dates. Important fields and relationships link to source, original reference, source publication/update timestamp, retrieval timestamp, effective timestamp when supplied, and status (verified, corroborated, reported, disputed, retracted, unknown). KEV membership, EPSS probability, severity, and verified exploitation evidence are separate assertion types.

Raw observations retain source identifier, retrieval time, response status, content checksum, parser version, terms/retention classification, and payload or permitted evidence pointer. Missing or disappeared records create a source observation/status change; they do not delete prior assertions. Corrections supersede or retract assertions with an explicit reason and timestamp. Historical states are reconstructed by selecting assertion versions effective at a requested time and applying the documented revision inputs.

Use stable IDs, source-scoped keys, unique canonical identifiers, foreign keys, and indexes for CVE IDs, identity, dates, severity, status, freshness, and sources. Enforce one canonical vulnerability per normalized CVE ID and uniqueness for source/record/version checksums where applicable. Store source-specific values rather than overwriting them. PostgreSQL full-text search and indexes are sufficient initially; partitioning, external search, retention duration, and graph projections remain open decisions.

## Required relationships
`source → ingestion_run → raw_observation → assertion → assertion_version`; `assertion → vulnerability field or relationship`; `revision → assertion_versions/parser_version`; `vulnerability ↔ identifier/metric/weakness/product/version/remediation/timeline_event`; and `product ↔ vendor`. Every relationship junction can reference its supporting assertion.

## Migration workflow

From `apps/api` with the project virtual environment active:

```bash
.venv/bin/alembic upgrade head
.venv/bin/alembic downgrade base
```

Autogeneration requires a reachable database containing the current schema:

```bash
.venv/bin/alembic revision --autogenerate -m "describe schema change"
```

Do not edit historical migrations after they have been applied to a shared
database. PostgreSQL integration verification is required before release.

## M4.1 PostgreSQL verification status

The schema and migration have been statically verified and exercised against
SQLite, but PostgreSQL verification is pending because this environment has no
PostgreSQL server, client, container runtime, or listening PostgreSQL port.
SQLite checks are not PostgreSQL compatibility evidence.

## M4.2 ingestion additions

`ingestion_runs` now records attempt limits and processed/accepted/rejected/
unchanged counters. `quarantine_records` preserves invalid input and its
validation reason without allowing it to update normalized records. These
changes are applied by the second Alembic migration.

M4.3 adds `source_sync_checkpoints` for source revision acquisition and processing state. It does not replace append-only observations: unchanged records are skipped by source key/checksum, changed records add observations and revisions, and absent records are retained.

M4.4 links `kev_records` and `epss_observations` to raw observations. KEV preserves catalog description, action, due date, ransomware, forensic, notes, and catalog version fields. EPSS permits historical score/percentile observations, including changed values for the same observation date, without overwriting prior rows.

PostgreSQL-specific migration and persistence verification is provided by the
CI service-container job. Local SQLite migration results must not be reported
as PostgreSQL results.

M4.5 adds NVD provenance fields to CVSS and CWE records and adds `nvd_applicabilities` and `nvd_references`. Applicability stores the original nested JSON tree plus selected CPE match boundaries; it does not replace AND/OR/negation semantics with a flattened product list. All NVD typed rows link back to the raw observation.

M4.6 extends `timeline_events` with deterministic event keys, raw-observation
links, source/retrieval timestamps, and JSON payloads. The uniqueness constraint
prevents duplicate replay events while preserving all underlying evidence.
