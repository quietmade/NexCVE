# ADR 0001: Project Direction
**Status:** Accepted for planning | **Date:** 2026-11-28

## Context
Vulnerability intelligence is fragmented and difficult to compare or trace.

## Decision
NexCVE will be a public evidence-aware platform. The MVP is limited to source-backed vulnerability profiles, lifecycle timelines, remediation references, provenance, revisions, freshness, and basic relationships. News, vendor/researcher context, advanced analytics, graph visualization, and automated correlation are explicitly deferred. It begins as a modular monolith and separates MVP from future expansion.

## Consequences
Prioritize provenance, temporal accuracy, and public browsing; defer microservices, Kubernetes, private workspaces, and advanced automation until measured need.

## Related decisions
- [ADR 0002: Public Access Model](0002-public-access-model.md)
- [ADR 0004: MVP Architecture and Runtime Boundary](0004-mvp-architecture-and-runtime.md)
