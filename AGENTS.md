# NexCVE Agent Instructions

**Status:** Active project guidance  
**Authority:** Repository-level operating rules; detailed decisions live in `PROJECT.md` and `docs/`.

## Project

NexCVE is a public, account-free vulnerability intelligence platform focused on
source-backed CVE profiles and historical traceability. The MVP is a modular
monolith with PostgreSQL as its system of record, Python ingestion workers, and
conditional Next.js/TypeScript plus Python/FastAPI runtimes.

## Before changing the project

1. Read `PROJECT.md`, `TASKS.md`, and the relevant documents in `docs/`.
2. Check the applicable ADRs in `docs/decisions/`.
3. Confirm the work is within the MVP boundary.
4. Preserve existing work and inspect the current repository state.

## Non-negotiable technical rules

- Never invent CVE data, dates, affected versions, exploitation status, or remediation.
- Preserve source attribution at field and relationship level.
- Keep raw observations, assertions, assertion versions, and normalized revisions traceable.
- Distinguish KEV membership, EPSS probability, CVSS severity, and verified exploitation evidence.
- Treat all external source content as untrusted input.
- Keep the MVP narrow; do not add infrastructure or dependencies without a documented requirement.
- Add tests for ingestion, normalization, idempotency, provenance, revisions, and data integrity.
- Keep documentation, task status, and changelog entries synchronized with implementation.

## Authorization boundaries

Ask before adding dependencies, changing architecture or source integrations, modifying
security/CI configuration, or making licensing/retention assumptions. Never commit,
push, deploy, delete, reset, clean, or modify global configuration without explicit
user authorization.
