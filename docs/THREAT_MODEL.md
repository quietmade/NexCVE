# Threat Model

**Status:** MVP security baseline  
**Purpose:** Identify trust boundaries and required controls for public reads
and source ingestion.

## Assets

- Source credentials and deployment secrets
- Database integrity and historical evidence
- Public availability and freshness signals
- Administrative ingestion controls
- Source terms, attribution, and permitted evidence

## Trust boundaries

1. Anonymous clients to public web/API.
2. Protected operators to ingestion controls.
3. Workers to external source endpoints.
4. Workers to PostgreSQL.
5. External content to parser, normalizer, and renderer.

## Primary threats and controls

| Threat | Required control |
|---|---|
| SSRF through source URLs | Approved hosts, scheme checks, DNS/address validation, timeout and redirect limits |
| Malformed or malicious feed data | Schema validation, size caps, quarantine, sanitization, no execution |
| Public abuse or denial of service | Rate limits, bounded queries, caching, request limits, monitoring |
| Unauthorized ingestion changes | Separate protected routes and least-privilege roles |
| Evidence tampering | Append-oriented observations/assertions, checksums, audit metadata |
| Data disclosure | Secret isolation, generic errors, minimal logs, encrypted backups |
| XSS from external content | Allowlist sanitization and framework output encoding |
| Supply-chain compromise | Pinned lockfile/toolchain, dependency review, CI audit gates |

## Incident expectations

Failures must preserve the last valid published state, expose an observable
status, and record enough metadata for investigation. A disclosure channel,
takedown/correction process, and operational ownership remain launch blockers.
