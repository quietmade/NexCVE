# API Design

**Status:** Planned MVP contract  
**Purpose:** Define the API boundary before application implementation.

## Scope

The MVP API serves public, account-free search and vulnerability profiles, plus
protected ingestion and operational controls. It does not expose accounts,
personalization, news correlation, or graph visualization.

## Boundaries

- **Public reads:** search, profile, revisions, evidence, timeline, freshness.
- **Protected operations:** ingestion runs, connector status, quarantine review,
  and administrative diagnostics.
- **Database:** never exposed directly to clients.
- **Frontend:** consumes versioned typed API responses and does not normalize
  authoritative data.
- **Quality:** versioned read endpoints expose structured findings,
  completeness, source coverage, freshness, and source comparisons without
  selecting a universal authority.
- **Public API:** M5.0 profile and collection contracts are documented in
  `docs/PUBLIC_API.md`; handlers return normalized response objects rather than
  SQLAlchemy models or raw observations.

## Contract requirements

- Validate query parameters and request bodies at the boundary.
- Use bounded pagination, deterministic sorting, and maximum page sizes.
- Return generic public errors; log diagnostic detail privately.
- Include source attribution, assertion status, freshness, and limitations in
  responses where relevant.
- Represent unknown dates and unavailable enrichment explicitly; never use
  retrieval time as an event date.
- Keep KEV, EPSS, CVSS, and exploitation evidence in separate response fields.
- Use parameterized database access and security headers.

## Initial resources

`GET /health`, `GET /freshness`, `GET /vulnerabilities`, and
`GET /vulnerabilities/{cveId}` are the initial public contract targets.
Revision and evidence representations may be nested or linked, but must retain
stable identifiers and source references.

The exact serialization, pagination envelope, error schema, and API versioning
are implementation tasks and must be captured in tests before release.
