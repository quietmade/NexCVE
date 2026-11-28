# Development Guide

**Status:** Active engineering guidance  
**Purpose:** Define implementation workflow, safety rules, and verification expectations.

Windows 11 Pro is primary development OS. OpenCode is primary coding agent; Antigravity is primary IDE; MCP integrations are used when necessary; GitHub is source control; GitHub Actions handles CI/CD.

Preserve existing work, maintain TASKS.md, update CHANGELOG.md, test alongside implementation, avoid dependencies, protect keys, authorize commits/pushes/deployments, never claim unverified data, and synchronize docs. Future work should document pinned tools and use Docker where it improves reproducibility. Secrets stay in ignored local configuration.

For each change: read requirements/ADRs, update tasks, make a focused change, add unit/integration/API/browser tests as applicable, run checks, update docs/changelog, and review provenance, security, accessibility, and compatibility. CI should validate docs, quality, builds, migrations, and Docker artifacts. Use least privilege, schema validation, parameterized queries, security headers, bounded input sizes, HTTPS, rate limits, bounded retries, SSRF-safe allowlisted source fetching, structured logs, health/freshness metrics, and explicit failure states. External content is untrusted and must be sanitized/encoded before display. Secrets remain in ignored local configuration and never logs.

## Phase 2 testing minimums
Connector contract fixtures, idempotency/replay tests, quarantine tests, normalization determinism tests, revision reconstruction tests, conflict/correction tests, migration tests, API validation/security tests, search tests, browser accessibility tests, load checks, backup restore tests, and freshness/recovery checks are required for the corresponding tasks.

## Repository foundation

Prerequisites:

- Node.js `>=22 <25` and npm `>=11 <12`
- Python `>=3.12,<3.15`
- Docker Compose for the local PostgreSQL service

Install frontend dependencies without changing dependency versions:

```bash
cd apps/web
npm ci
```

Install API and test dependencies in a virtual environment:

```bash
cd apps/api
python -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Copy `.env.example` to `.env` and replace local-only values as needed. Never
commit `.env` or production credentials.

Start PostgreSQL:

```bash
docker compose --env-file .env -f infra/docker-compose.yml up -d postgres
```

Run the application shells:

```bash
cd apps/web && npm run dev
cd apps/api && .venv/bin/uvicorn nexcve_api.main:app --app-dir src --reload
```

Foundation checks:

```bash
cd apps/web && npm run typecheck && npm run lint && npm run build
cd apps/api && .venv/bin/python -m pytest && .venv/bin/ruff check src tests && .venv/bin/ruff format --check src tests
```

Database checks:

```bash
cd apps/api
.venv/bin/alembic upgrade head
.venv/bin/alembic downgrade base
.venv/bin/alembic upgrade head
```

The model tests use SQLite for portable constraint and relationship checks.
PostgreSQL migration and integration checks require the local PostgreSQL
service and must not be reported as passed when that service is unavailable.

`apps/api/requirements.lock` records the resolved virtual-environment packages
and excludes the editable local package. PostgreSQL verification requires an
existing approved PostgreSQL service or container runtime; do not install
system packages as part of normal repository work.

Run the ingestion and migration checks with:

```bash
cd apps/api
.venv/bin/ruff check src tests migrations
.venv/bin/ruff format --check src tests migrations
.venv/bin/python -m pytest
.venv/bin/python -m compileall -q src tests migrations
.venv/bin/alembic upgrade head
```

The CVE List V5 adapter accepts a local checkout or test records; acquisition
and scheduling are intentionally not part of M4.2.

## Local API verification with Postman

The repository includes a Postman Collection v2.1 at
`tests/postman/NexCVE.postman_collection.json` and a credential-free local
environment at `tests/postman/NexCVE.local.postman_environment.json`. Import
both files, select **NexCVE local**, start the API, and run **System → Health
Check**. See [`tests/postman/README.md`](../tests/postman/README.md) for the
complete workflow.

The collection must contain only routes that exist in the FastAPI application.
Do not add Newman, Postman API keys, or cloud credentials without explicit
approval.

M4.3 local acquisition is explicit: `CveListAcquirer(Path(...)).discover_local()`. Remote synchronization is never implicit and requires `remote_enabled=True`.

M4.4 threat-intelligence adapters are internal and fixture-driven. Use `KevAdapter` for the CISA catalog JSON and `EpssAdapter` for FIRST's documented CSV fields; pass them to `ThreatIntelEngine`. No network acquisition occurs implicitly.

## PostgreSQL integration verification

The local development environment must provide PostgreSQL; SQLite is not a
substitute for PostgreSQL verification. The CI workflow provisions an isolated
PostgreSQL 16 service and runs:

```bash
NEXCVE_DATABASE_URL=postgresql+psycopg://... alembic upgrade head
NEXCVE_POSTGRES_INTEGRATION=1 python -m pytest tests/test_postgres_integration.py
alembic downgrade base
alembic upgrade head
alembic check
```

Credentials shown here are CI-only fixture credentials and must not be reused
for production. The current local environment has no PostgreSQL executable,
server, client, container runtime, or port-5432 listener, so PostgreSQL
verification remains pending locally.

## Publication and local tooling notes

The repository's `opencode.json` keeps the filesystem MCP server project-level
and portable by using the project-relative path `.`. If OpenCode starts the MCP
server outside the repository root, launch it from the NexCVE root or replace
that argument in a local, uncommitted configuration with the checkout path.
Do not put personal absolute paths in the published configuration.

The PostgreSQL values in `.env.example`, `infra/docker-compose.yml`, and CI
configuration are disposable development/test placeholders only. They must
never be reused in production or committed as real credentials.

`apps/api/requirements.lock` is preserved as a platform-specific snapshot
generated from the project virtual environment. It excludes the editable local
package and may require regeneration when the Python version, platform, or
dependency declarations change; it is not a universal cross-platform lockfile.

NVD acquisition is explicit and fixture-friendly. Configure `NVD_API_KEY` only in the runtime environment when needed; use `NvdApiClient(base_url=...)` with a local test server or fixture adapter for tests. Do not place keys in `.env.example`, source, logs, or Postman files.

Timeline queries are available through the versioned `/v1/vulnerabilities/{cve_id}`
history routes documented in `docs/TIMELINE_DESIGN.md`. They use bounded
pagination and never infer removals from missing source fields.
