# Architecture

**Status:** Approved Phase 1 architecture baseline  
**Purpose:** Define MVP runtime boundaries, deployment shape, and reliability expectations.

## Direction
Start with a modular monolith: one deployable product with explicit boundaries. Do not prematurely introduce microservices, Kubernetes, or unnecessary infrastructure.

## Stack
The proposed baseline is Next.js/TypeScript/Tailwind for the public web application, FastAPI/Python for the typed API and ingestion domain, PostgreSQL for canonical and historical data, Python workers for source synchronization, Docker for reproducible environments, and GitHub Actions for CI. This is a modular monolith deployed as a small number of processes, not a microservice fleet. Ollama is deferred and never authoritative.

The dual Node/Python boundary is justified only if the project needs Next.js server rendering plus Python's ingestion/data tooling. The API must remain a single typed contract; if early implementation shows no such need, consolidate rather than preserving two runtimes by default.

## MVP module boundaries
Presentation/public routing; API/query boundary; vulnerability identity and normalization; source adapters and ingestion; observations/assertions/revisions/provenance; CVSS/CWE/product/remediation enrichment; timeline/freshness; operations.

Deferred modules: news/vendor/researcher intelligence, advanced analytics, graph projections, and automated correlation. Modules own their application logic and tables; cross-module access occurs through typed interfaces or read projections, not arbitrary table mutation.

## Flow and operations
Adapters fetch allowlisted public records, store run/observation metadata, normalize entities, record field and relationship assertions, create revisions, and update read projections. Work is idempotent, retryable with bounded exponential backoff, rate-limit aware, quarantines invalid data, and emits structured logs/metrics. Public reads are separate from protected ingestion controls. Initial deployment may contain web, API, worker, PostgreSQL, and a scheduler; no Redis/Kafka/search cluster/graph database is required for MVP.

## Boundaries and operations
- Frontend: rendering, navigation, accessibility, query presentation; never authoritative normalization.
- API: validation, public reads, protected administrative/ingestion controls, pagination, generic errors.
- Workers: source fetch, checksum/deduplication, parsing, quarantine, normalization invocation, revision creation.
- Database: constraints, foreign keys, temporal/assertion storage, transactions, indexes, backups.
- Scheduling: explicit per-source schedules and checkpoints; a missed run is observable, not silently skipped.
- Configuration: environment-provided secrets and deployment settings; committed examples contain placeholders only.
- Error handling: classify validation, source, rate-limit, authorization, transient, and integrity failures; expose safe public errors and detailed structured private logs.
- Deployment: HTTPS reverse proxy/load balancer, public web/API, private worker/admin paths, isolated database network, least-privilege database roles.

## Phase 2 repository layout

```text
apps/web/       Next.js public application shell
apps/api/       FastAPI application shell and API tests
infra/          Local infrastructure configuration
scripts/        Reserved for verified maintenance scripts
tests/          Reserved for cross-component tests
docs/           Project documentation and ADRs
```

The ingestion worker boundary is deferred until the data-engine milestone
requires it; no empty `workers/` directory is created.

## Local services

Phase 2 provides PostgreSQL through `infra/docker-compose.yml`. Web and API
processes run directly from their application directories during development.
The compose file does not introduce queues, search infrastructure, or a
production deployment topology.

## MVP reliability targets
Targets are initial engineering budgets, to be validated after deployment: 99% of scheduled supported-source runs complete or enter an observable terminal state within 24 hours; no source is displayed as fresh without a recorded successful retrieval; unchanged replay is idempotent; public profile/search reads target p95 under 750 ms at MVP load; daily encrypted backups are restore-tested at least monthly; recovery point objective is 24 hours and recovery time objective is 8 hours.
