# NexCVE Documentation

**Status:** Active project documentation index

## Purpose

This directory contains the engineering blueprint for NexCVE. It is the
authoritative source for product boundaries, architecture, evidence handling,
source integrations, security requirements, and implementation expectations.

## Document map

| Area | Documents |
|---|---|
| Product | [Requirements](PRODUCT_REQUIREMENTS.md), [project charter](../PROJECT.md), [roadmap](../ROADMAP.md) |
| Architecture | [Architecture](ARCHITECTURE.md), [database design](DATABASE_DESIGN.md), [API design](API_DESIGN.md), [ADRs](decisions/) |
| Data intelligence | [Sources](DATA_SOURCES.md), [ingestion](INGESTION_PIPELINE.md), [data quality](DATA_QUALITY.md) |
| Engineering | [Development guide](DEVELOPMENT_GUIDE.md), [testing strategy](TESTING_STRATEGY.md) |
| Security | [Threat model](THREAT_MODEL.md), [security policy](../SECURITY.md) |

`AGENTS.md` contains concise repository instructions for coding agents.
`.opencode/skills/` contains installed third-party or reusable skill
instructions and is not rewritten as project documentation.

## Authority and status

The current MVP boundary is defined by `PROJECT.md` and
`PRODUCT_REQUIREMENTS.md`. Architectural decisions are recorded in the ADRs.
Unresolved licensing, retention, hosting, and disclosure decisions remain
explicitly open and are not to be inferred by implementers.
