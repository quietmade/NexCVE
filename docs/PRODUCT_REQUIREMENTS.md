# Product Requirements

**Status:** Approved Phase 1 MVP requirements  
**Purpose:** Define the user-facing MVP boundary and measurable product behavior.

## Definition
NexCVE is a public vulnerability intelligence platform for source-backed CVE
profiles and historical traceability. No registration, authentication, login, or
accounts are required for public use.

## MVP capabilities
1. CVE ingestion and normalized vulnerability records.
2. Searchable CVE profiles with identifiers, descriptions, CVSS, CWE, affected products/versions, references, remediation references, KEV, EPSS, freshness, and provenance.
3. Basic lifecycle timelines with explicit unknown dates and evidence status.
4. Historical revisions and source-conflict visibility.
5. Basic search metrics and operational freshness indicators.

## Deferred capabilities
Newsroom/news correlation, vendor and researcher dashboards, knowledge-graph visualization, advanced analytics, accounts/personalization, and automated scanning.

## Evidence and quality
Every published field and relationship retains source, original reference, source publication/update timestamp when available, retrieval timestamp, assertion status, and transformation provenance. Verified facts, corroborated claims, reported claims, disputed claims, and unknown values are separate. Missing dates remain unknown. Source conflicts are surfaced. Pages must be accessible, responsive, canonical, timestamped, and explain confidence, freshness, and limitations.

## Acceptance criteria
- A supported source record produces one canonical vulnerability identity and retains its source-scoped identity.
- Re-ingesting unchanged input creates no duplicate entity or assertion version.
- Changed input creates a traceable revision and permits reconstruction of the prior normalized state.
- A profile distinguishes published severity, KEV membership, EPSS probability, and verified exploitation evidence.
- Search returns bounded, deterministic results for identifiers and supported filters.
- A timeline never substitutes retrieval time for event time and displays precision/unknown status.
- A source conflict is visible with both assertions and their statuses.
- Public pages expose attribution and freshness; no unsupported claim is presented as fact.

## Out of scope
News content and inferred news links, prediction beyond displaying EPSS, private workspaces, user submissions, exploit development, scanning, and graph visualization.

## External decisions
Licensing/redistribution, retention duration, hosting jurisdiction, scale targets beyond MVP SLOs, and public API policy require approval outside this documentation change.
