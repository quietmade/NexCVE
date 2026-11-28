# ADR 0005: Historical Evidence and Revision Model
**Status:** Accepted for planning | **Date:** 2026-11-28

## Context
Source records change, conflict, disappear, and may be corrected. Silent overwrite would make historical vulnerability states and prior public claims impossible to reconstruct.

## Decision
Retain source observations with checksums, source/retrieval timestamps, parser version, response status, and permitted payload/evidence references. Convert observations into field- or relationship-level assertions. Version assertions rather than overwriting them. Generate normalized revisions from assertion versions and record the inputs used. Corrections and retractions supersede assertions explicitly; disappeared records create status observations and do not erase prior history.

This is append-oriented evidence and revision tracking, not full event sourcing. Current read models may be materialized for performance, but every published value must be traceable to its supporting assertion(s).

## Consequences
Historical state reconstruction is practical but requires explicit effective-time semantics, retention/licensing policy, conflict display, and parser-version tracking. Raw payload retention remains subject to source terms and legal approval.

## Related decisions
- [ADR 0004: MVP Architecture and Runtime Boundary](0004-mvp-architecture-and-runtime.md)
- [Database Design](../DATABASE_DESIGN.md)
- [Data Sources](../DATA_SOURCES.md)
