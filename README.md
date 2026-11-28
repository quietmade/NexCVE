# NexCVE

NexCVE is a public, account-free vulnerability intelligence platform focused on
source-backed CVE profiles and historical traceability.

**Status:** Documentation and engineering blueprint complete; application implementation has not started.

## Purpose

NexCVE makes public vulnerability information searchable, attributable, and
historically explainable. It is not a scanner and does not replace authoritative
vulnerability sources.

## Principles
- No registration, authentication, login, or user accounts.
- Preserve source, original reference, publication date, retrieval date, and verification status for important data.
- Distinguish discovery, vendor notification, public disclosure, CVE publication, patch release, and first known exploitation dates.
- Separate verified facts from reported claims; never invent missing dates.

## MVP modules
Source ingestion; normalization and identity; provenance and revision history; CVE search and profiles; CVSS/CWE and affected-version display; KEV/EPSS enrichment; remediation references; basic timelines; freshness and operational status.

## Deferred modules
Newsroom and news correlation; vendor and researcher intelligence dashboards; knowledge-graph visualization; advanced analytics; accounts and personalization; automated vulnerability scanning.

## Documentation

Start with:

1. [Project charter and scope](PROJECT.md)
2. [Task register and first implementation task](TASKS.md)
3. [Roadmap](ROADMAP.md)
4. [Agent instructions](AGENTS.md)

Engineering documentation:

- [Product requirements](docs/PRODUCT_REQUIREMENTS.md)
- [System architecture](docs/ARCHITECTURE.md)
- [Database and evidence model](docs/DATABASE_DESIGN.md)
- [API design](docs/API_DESIGN.md)
- [Ingestion pipeline](docs/INGESTION_PIPELINE.md)
- [Data sources](docs/DATA_SOURCES.md)
- [Data quality](docs/DATA_QUALITY.md)
- [Testing strategy](docs/TESTING_STRATEGY.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Development guide](docs/DEVELOPMENT_GUIDE.md)
- [Architecture decision records](docs/decisions/)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## Documentation conventions

Project-owned documents use relative links, explicit status, and measurable
requirements. Third-party Agent Skills under `.opencode/skills/` are preserved
as installed and are not project design authority.

## Status
Documentation foundation only. No implementation is claimed. Phase 1 engineering decisions are documented, but source licensing, redistribution, retention, hosting, and production disclosure-channel decisions remain external approvals. No LICENSE file exists.
