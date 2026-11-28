# Task Register

**Status:** Active task register  
**Purpose:** Track planned work, acceptance criteria, and the next actionable implementation task.

`[x]` complete; `[ ]` planned. A task is complete only when its acceptance criteria and verification evidence exist. Phase 1 documentation is complete; implementation remains planned.

## M0 - Product Foundation
- [x] Charter, account-free direction, rules, and pending license decision.
## M1 - Product Requirements
- [x] Narrow MVP scope, deferred capabilities, and evidence requirements.
## M2 - Architecture and Database Design
- [x] Modular monolith, service boundaries, practical evidence model, relationships, provenance, and dates.
## M3 - Repository and Infrastructure
- [x] Define repository structure; local environment; PostgreSQL Docker Compose and GitHub Actions foundation. Runtime verification and a local Postman collection are complete; Docker verification remains environment-dependent.
## M4 - Vulnerability Data Engine
- [x] Database foundation: SQLAlchemy models, connection/session lifecycle, append-oriented evidence tables, initial Alembic migration, portable model tests, and migration upgrade/downgrade checks.
- [x] M4.2 ingestion foundation: CVE List V5 adapter, run lifecycle, raw observations, checksums, quarantine, bounded retries, idempotent replay, and automated tests. PostgreSQL integration remains pending.
## M5 - Vulnerability Explorer
- [ ] Search; profiles; CVSS/CWE; affected versions; KEV/EPSS; remediation; freshness.
## M6 - Historical Intelligence
- [ ] Timelines; historical revisions; temporal validation; bounded backfill.
## M7 - News Intelligence
- [ ] Deferred: news feeds and automated news-to-CVE correlation.
## M8 - Vendor and Researcher Intelligence
- [ ] Deferred: vendor/researcher views. MVP identity resolution is limited to canonical vulnerability/product identifiers.
## M9 - Analytics and Knowledge Graph
- [ ] Deferred: advanced analytics, graph visualization, and optional Ollama evaluation.
## M10 - Testing and Deployment
- [ ] Tests; CI/CD; release, monitoring, backup, deployment, accessibility, and performance reviews.

## MVP acceptance criteria
- [ ] Supported CVE source records ingest into canonical vulnerability entities without duplicate canonical IDs.
- [ ] Invalid or schema-incompatible source records are quarantined with a reason and do not alter published data.
- [ ] Every published field and relationship has source, original reference, source timestamp when available, retrieval timestamp, assertion status, and parser/normalization provenance.
- [ ] A changed source observation creates a new assertion version/revision; prior published states remain reconstructable.
- [ ] Conflicting assertions remain visible and are not silently resolved into a single fact.
- [ ] Missing, withdrawn, or disappearing source records are marked according to documented policy and are not silently deleted.
- [ ] Search supports CVE identifier, text, severity, KEV status, EPSS availability, and date filters with bounded pagination.
- [ ] KEV membership, EPSS probability, published severity, and verified exploitation evidence are separately labeled.
- [ ] Basic timelines distinguish publication, disclosure, patch, and known-exploitation evidence; unknown dates remain unknown.
- [ ] Failed runs expose status, error class, source, checkpoint/retry state, and recovery action.
- [ ] Public reads require no account; ingestion and administration are protected.
- [ ] Security, backup/restore, accessibility, and freshness launch gates are evidenced before release.

## Phase 2 task cards
The implementation order and dependencies are specified in `ROADMAP.md`. M3 established the repository layout and runtime shells. M4.2 provides the internal ingestion foundation without remote acquisition scheduling or an ingestion API. The next actionable task is **M4.3 source acquisition and normalization enrichment**.

- [x] M4.2 ingestion foundation: CVE List V5 adapter, run lifecycle, raw observations, checksums, quarantine, bounded retries, idempotent replay, and automated tests. PostgreSQL integration remains pending.
- [x] M4.3 controlled CVE List acquisition, source revision checkpoints, incremental replay, and field-level normalization for lifecycle metadata, descriptions, references, and container provenance. PostgreSQL integration remains pending.
- [x] M4.4 threat-intelligence enrichment: CISA KEV and FIRST EPSS adapters, typed historical observations, provenance links, validation, idempotency, quarantine, and tests. PostgreSQL integration remains pending.
- [ ] M4.1 PostgreSQL integration verification: CI service-container coverage added; local execution remains pending because PostgreSQL is unavailable.

- [x] M4.5 NVD API 2.0 adapter, controlled pagination/retry acquisition, checkpoint-compatible ingestion, CVSS/CWE/reference/CPE enrichment, historical provenance, and PostgreSQL CI coverage. Live PostgreSQL/CI execution remains environment-dependent.
- [x] M4.6 vulnerability timeline and change intelligence: deterministic provenance-linked events, historical query services, source comparison, and versioned history routes. PostgreSQL execution remains CI-dependent.
- [x] M4.7 data quality and cross-source reconciliation: structured validation findings, completeness/coverage/freshness summaries, and conflict-preserving API queries. PostgreSQL execution remains CI-dependent.
- [x] M5.0 public vulnerability API: versioned profiles, collection filters, intelligence endpoints, response contracts, caching, rate protection, and OpenAPI documentation.
- [x] M5.1 search, discovery, and responsive Next.js interface backed by real public API data.
- [x] M5.3 vulnerability analytics API and responsive dashboard using database-level aggregations.
- [x] M5.4 public experience polish: shared navigation, live homepage statistics, methodology page, error routes, SEO metadata, sitemap, and robots configuration.
- [x] M5.5 NexCVE Intelligence Interface 2.0: dark-first design system, shared shell and UI primitives, redesigned homepage/search/analytics/profile/methodology pages, and per-route SEO metadata. Frontend-only; no API or database changes.
