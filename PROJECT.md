# NexCVE Project Charter

**Status:** Approved Phase 1 project direction  
**Purpose:** Establish project identity, MVP scope, success indicators, and launch gates.

## Vision
Make vulnerability intelligence understandable, traceable, and publicly accessible without an account.

## Scope
Aggregate and normalize public vulnerability intelligence, expose searchable CVE profiles and basic timelines, correlate remediation and exploitation signals without conflating their meanings, and make source evidence traceable. Audiences include defenders, researchers, developers, leaders, and the public.

## MVP boundary
The MVP includes CVE Program CVE List V5 and NVD-backed vulnerability records, CVSS, CWE, affected products and versions, CISA KEV status, FIRST EPSS scores, available remediation references, field/relationship-level provenance, freshness, historical revisions, search, profiles, and basic lifecycle timelines.

News, inferred news-to-CVE correlation, vendor/researcher dashboards, graph visualization, advanced analytics, accounts, personalization, and automated scanning are post-MVP or future scope.

## Non-goals for MVP
Private workspaces, user submissions, exploit development, replacing authoritative sources, and premature microservices/Kubernetes.

## Success indicators
Records trace to original references; users can distinguish lifecycle dates, source status, confidence, KEV membership, EPSS probability, and evidence of exploitation; profiles explain severity, products, fixes, and freshness; revisions are reconstructable; ingestion failures are visible and recoverable; browsing works without identity.

## Launch gates
The MVP cannot launch until source terms and redistribution rights are approved, security/takedown/privacy policies are published, backups are restore-tested, supported-source freshness targets are met, and all acceptance criteria in `TASKS.md` are verified.

## Rules
Preserve existing work; maintain TASKS.md; update CHANGELOG.md; test future implementation; avoid unnecessary dependencies; protect keys; authorize commits, pushes, and deployments; never present unverified data as confirmed; synchronize docs with implementation.
