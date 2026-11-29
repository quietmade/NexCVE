# Testing Strategy

**Status:** Required before MVP release  
**Purpose:** Define verification for ingestion, evidence, APIs, and public pages.

## Test levels

| Level | Coverage |
|---|---|
| Unit | Parsing, validation, normalization, version comparison, status rules |
| Contract | Source fixtures, connector schemas, API response/error contracts |
| Integration | PostgreSQL constraints, transactions, revisions, projections |
| Replay | Idempotent ingestion, unchanged/changed source observations |
| Security | SSRF, input limits, authorization boundaries, sanitization, headers |
| API | Search filters, pagination, attribution, freshness, unknown values |
| Browser | Public search/profile/timeline flows, canonical links, accessibility |
| Operations | Retry/quarantine/recovery, freshness, backup restoration |
| Database | Model metadata, foreign keys, uniqueness, migration upgrade/downgrade |

## Minimum acceptance evidence

Every MVP task must name its tests and verification command. Release evidence
must show that duplicate records do not duplicate entities, changed records
create reconstructable revisions, conflicts remain visible, failed runs are
recoverable, and public responses do not expose internal errors or untrusted
markup.

Coverage thresholds and concrete tool commands are deferred until repository
foundation selects the toolchain; the quality requirements above are not
optional.

## Phase 2 verification

The repository foundation is verified with:

```bash
cd apps/web
npm ci
npm run typecheck
npm run lint
npm run build

cd ../api
.venv/bin/ruff check src tests
.venv/bin/ruff format --check src tests
.venv/bin/python -m pytest
.venv/bin/python -m compileall -q src tests
```

The local Postman collection tests the currently implemented `GET /health`
route. It asserts HTTP 200, JSON content type, the exact `{"status":"ok"}`
schema, and observes response time under one second. Postman remains local-only;
Newman is not part of CI.

M4 adds SQLite-backed model/constraint tests and offline migration checks where
possible. PostgreSQL-specific integration remains a separate required check
when Docker or a PostgreSQL service is available.

## M4.2 ingestion coverage

The ingestion test suite covers valid and malformed CVE JSON, identifier and
metadata validation, size limits, checksum preservation, unchanged replay,
changed-record history, distinct source keys, quarantine capture, transient
retry bounds, partial runs, and migration upgrade/downgrade cycles. These tests
run against isolated SQLite databases unless explicitly marked PostgreSQL
integration.

M4.3 additionally tests local acquisition discovery, disabled remote sync, revision capture, checkpoint advancement, multi-language descriptions, container attribution, and reference tags using offline fixtures.

M4.4 tests cover KEV and EPSS parsing, validation boundaries, optional fields, historical observations, idempotent replay, changed scores, unknown CVE quarantine, typed associations, and independence of KEV and EPSS data using offline SQLite fixtures.

PostgreSQL integration is separate from SQLite verification. CI provisions
PostgreSQL 16 and tests migration cycles, expected tables, UUID/JSONB support,
foreign-key-backed persistence, and transaction rollback. It has not been
executed in the current local environment.

M4.5 tests cover NVD API 2.0 parsing, malformed responses, pagination/date filters, optional API-key handling, CVSS/CWE/reference/CPE normalization, changed-record history, and checkpoint persistence. PostgreSQL CI additionally checks NVD JSON applicability/reference and CVSS persistence; live NVD network access is not used. CWE regression tests cover repeated descriptions, repeated weakness entries, language variants, distinct identifiers, incomplete payloads, replay idempotency, and multi-observation history; a PostgreSQL integration test verifies duplicate payloads under the real unique constraint.

M4.6 tests cover deterministic event creation, replay idempotency, chronological
ordering, filtering, pagination, and API route registration. PostgreSQL CI also
persists a timeline event with JSON payload and source attribution.
