# ADR 0003: Initial Technology Stack
**Status:** Proposed | **Date:** 2026-11-28

## Decision
Propose Next.js, TypeScript, Tailwind CSS, Python, FastAPI, PostgreSQL, Python workers, Docker, and GitHub Actions, subject to ADR 0004's runtime-boundary decision. Ollama is deferred for local, reviewable experiments and is not authoritative.

## Deferrals
Do not introduce microservices, Kubernetes, graph databases, search clusters, Redis, Kafka, or other infrastructure before measured requirements demand them. Validate source volume, search scale, graph patterns, hosting, licensing, observability, and AI value first. This ADR authorizes no implementation or package installation.

## Related decisions
- [ADR 0004: MVP Architecture and Runtime Boundary](0004-mvp-architecture-and-runtime.md)
