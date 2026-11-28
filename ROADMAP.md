# Roadmap

**Status:** Active implementation roadmap  
**Purpose:** Order the work required to move from the documentation blueprint to the MVP.

1. Foundation: requirements, MVP boundary, architecture, evidence model, source policy, security gates.
2. Repository and database: repository foundation, runtime verification, SQLAlchemy models, and initial migration are complete; PostgreSQL integration verification remains environment-dependent.
3. Data engine: M4.2 ingestion lifecycle, CVE List V5 parsing, raw observations, provenance, revisions, and idempotent replay are complete; acquisition scheduling and normalization enrichment remain.
4. MVP explorer: search, profiles, CVSS/CWE, affected versions, KEV/EPSS, remediation, freshness, timelines.
5. Hardening: tests, accessibility, performance, observability, backups, recovery, CI/CD, and launch review.
6. Post-MVP intelligence: newsroom, vendor/researcher context, analytics, graph, and only then evaluated correlation automation.

Future: broader sources, news aggregation, richer analytics, graph visualization, optional local Ollama assistance, and public APIs after governance. Licensing/redistribution, retention, hosting, legal jurisdiction, and disclosure channel remain external decisions. MVP remains a modular monolith.

## Phase 2 implementation sequence
1. **Repository foundation** — establish agreed project layout, pinned toolchain policy, local configuration template, Docker development boundary, and CI skeleton. Depends on Phase 1. Output: reproducible empty application shell; acceptance: clean setup and CI documentation, no secrets.
2. **Database setup and migrations** — create PostgreSQL schema for sources, runs, observations, assertions, revisions, vulnerabilities, identifiers, products, versions, metrics, and relationships. Depends on repository foundation. Output: forward migrations and rollback policy; acceptance: constraints, indexes, and migration tests pass.
3. **Backend API foundation** — implement the public read boundary and protected ingestion boundary with typed error responses, validation, security headers, and structured logs. Depends on database setup. Output: health/freshness and profile/search contracts; acceptance: invalid input is rejected and protected routes are inaccessible anonymously.
4. **CVE ingestion engine** — implement run lifecycle, raw observation retention, checksums, idempotency, quarantine, bounded retries, and failure reporting. Depends on database setup and API foundation. Output: replayable ingestion core; acceptance: duplicate input is safe, malformed input is quarantined, failures are observable.
5. **Source adapters** — add CVE List V5, NVD, KEV, and EPSS adapters first; GitHub/vendor advisories follow only after terms review. Depends on ingestion engine. Output: source-specific fixtures and adapters; acceptance: each adapter records source metadata, timestamps, parser version, and attribution.
6. **Normalization and provenance** — map source observations into canonical entities and field/relationship assertions without losing source-specific values. Depends on adapters. Output: deterministic normalization and revision creation; acceptance: conflicts remain visible and historical states can be reconstructed.
7. **Search API** — provide bounded search, filtering, sorting, pagination, and freshness metadata using PostgreSQL capabilities. Depends on normalized records. Output: documented read contract; acceptance: identifier, text, severity, KEV, and date queries are tested.
8. **Frontend CVE explorer** — build accessible public search, profile, evidence, revision, freshness, and timeline views. Depends on search API. Output: responsive MVP UI; acceptance: keyboard access, canonical URLs, source attribution, and unknown dates are handled.
9. **Testing and CI/CD** — add unit, contract, integration, browser, security, accessibility, load, migration, replay, and restore tests. Depends on all prior work. Output: release gates and runbooks; acceptance: all launch gates are evidenced.

M4.3 added explicit CVE List V5 checkout acquisition, source revision checkpoints, and field-level provenance normalization; scheduling and projections remain deferred.
M4.4 adds KEV catalog membership and historical EPSS probability enrichment while keeping exploitation evidence, probability, and severity distinct.
PostgreSQL integration verification remains an environment-dependent release gate; CI coverage is configured but not locally executed.

M4.5 adds NVD API 2.0 enrichment for CVSS, CWE, references, and nested CPE applicability while preserving source-specific historical evidence.
M4.6 adds queryable vulnerability timelines, deterministic change events, historical enrichment views, and source comparison.
M4.7 adds deterministic data-quality findings and provenance-preserving cross-source reconciliation.
M5.0 adds the first stable, public, read-only vulnerability API under `/v1`.
M5.1 adds shareable vulnerability search and the initial public discovery interface.
M5.3 adds database-backed vulnerability analytics and a responsive dashboard.
M5.4 brings the public search, profile, analytics, and methodology experience together with shared navigation and discoverability metadata.
M5.5 restyles the complete public experience as a dark-first intelligence interface with a shared design system and no backend changes.
