# Changelog

**Purpose:** Preserve a chronological record of project-owned documentation and implementation changes.

## Unreleased
### Added
- Initial project documentation foundation: charter, requirements, roadmap, tasks, contribution and security guidance, architecture, database, data sources, development guide, and ADRs.
- Phase 1 engineering blueprint: narrowed MVP, measurable acceptance criteria, source limitations, security/reliability requirements, practical historical evidence revisions, Phase 2 sequence, and ADRs 0004-0005.
- Phase 2 repository foundation: Next.js/TypeScript/Tailwind and FastAPI application shells, pinned dependency manifests, local PostgreSQL Compose configuration, environment template, and CI checks.
- Phase 2 verification: completed frontend and backend runtime checks, added local Postman collection/environment for the implemented health endpoint, and documented local API testing.
- M4 database foundation: added SQLAlchemy models, PostgreSQL configuration, transaction/session helpers, Alembic environment and initial migration, plus model and migration tests.
- M4.2 ingestion foundation: added the CVE List V5 adapter, ingestion lifecycle, raw evidence preservation, checksum idempotency, quarantine handling, bounded retries, and ingestion tests.
### Notes
No domain implementation, database migration, deployment workflow, or production credentials are included. License, source redistribution, retention, hosting, and production disclosure-channel decisions remain pending.

- M4.2 ingestion foundation: added the CVE List V5 adapter, ingestion lifecycle, raw evidence preservation, checksum idempotency, quarantine handling, bounded retries, and ingestion tests.
- M4.3 acquisition and normalization: added opt-in official Git synchronization, local checkout discovery, source revision checkpoints, and provenance-preserving lifecycle/description/reference assertions.
- M4.4 threat intelligence: added CISA KEV and FIRST EPSS adapters, typed historical observations, provenance links, validation, idempotency, and quarantine handling.
- Added PostgreSQL 16 CI service-container migration and persistence integration checks; local PostgreSQL verification remains pending.

- M4.5 NVD enrichment: added API 2.0 parsing/acquisition, bounded pagination and retry handling, CVSS/CWE/reference/CPE provenance, historical records, and PostgreSQL CI coverage.
- M4.6 timeline intelligence: added deterministic provenance-linked events, historical query services, source comparison, and versioned vulnerability history routes.
- M4.7 data quality: added structured validation findings, transparent completeness/coverage/freshness summaries, and conflict-preserving reconciliation endpoints.
- M5.0 public API: added versioned read-only vulnerability profiles, collections, intelligence endpoints, OpenAPI contracts, ETags, and documented rate protection.
- M5.1 discovery: added keyword search, filtering/sorting support, shareable search URLs, and a responsive Next.js vulnerability explorer.
- M5.3 analytics: added SQL-backed overview, severity, trends, KEV, EPSS, CWE, vendor, and product analytics with a responsive dashboard.
- M5.4 public experience: added shared navigation/footer, live homepage metrics, methodology page, custom 404, sitemap, robots, focus states, and reduced-motion support.
- M5.5 interface 2.0: rebuilt the public frontend on a dark-first design system with a new application shell, redesigned homepage, search workspace, analytics dashboard, intelligence profile layout, methodology content, SEO metadata, sitemap/robots configuration, and accessible UI primitives. No backend or API contract changes.
- NVD reliability: deduplicated repeated CWE descriptions per observation using the classification identity constraint, preserving distinct identifiers, language preference, source attribution, and raw observation evidence. Added SQLite and PostgreSQL regression coverage for duplicate, language-variant, incomplete, replayed, and multi-observation payloads.
