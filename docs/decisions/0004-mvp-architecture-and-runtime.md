# ADR 0004: MVP Architecture and Runtime Boundary
**Status:** Accepted for planning | **Date:** 2026-11-28

## Context
NexCVE needs a public searchable web application and Python-oriented source ingestion, but has no MVP requirement for distributed queues, external search, or graph infrastructure.

## Decision
Use a modular monolith with Next.js/TypeScript for public rendering and API-facing presentation, FastAPI/Python for the typed backend and ingestion domain, PostgreSQL as the system of record, and Python workers plus a scheduler for synchronization. Deploy these as bounded processes around one database, with public reads separated from protected ingestion controls.

The dual-runtime choice is conditional: it remains justified only while Python ingestion/data tooling and Next.js rendering provide material value. No Redis, Kafka, Elasticsearch, graph database, Kubernetes, or microservice split is introduced without measured MVP requirements.

## Consequences
The project accepts two runtimes and a typed API boundary in exchange for practical ingestion tooling. Module ownership, database constraints, structured errors, least-privilege roles, and observability are required to prevent an accidental distributed system.

## Related decisions
- [ADR 0001: Project Direction](0001-project-direction.md)
- [ADR 0003: Initial Technology Stack](0003-initial-technology-stack.md)
- [ADR 0005: Historical Evidence and Revision Model](0005-historical-evidence-model.md)
