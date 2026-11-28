# Security Policy

**Status:** MVP security baseline  
**Purpose:** Define security expectations, trust boundaries, and production launch blockers.

NexCVE publishes public intelligence and must not expose secrets, private data, or unsupported claims as facts. Do not put sensitive exploit details in public issues; a private reporting channel will be selected before production. Validate all external content at boundaries, use parameterized queries, encode/sanitize output, protect keys, use least privilege, preserve provenance, treat feeds as untrusted input, and keep administrative ingestion controls separate from public access.

## Required controls
- Allowlist source schemes/hosts, resolve and reject private/reserved addresses, cap response size, set timeouts, and prevent unsafe redirects to reduce SSRF risk.
- Validate source schemas, quarantine malformed records, checksum observations, and make retries bounded and idempotent.
- Apply security headers, HTTPS, bounded request bodies, public API rate limits, generic public errors, structured private logs, and protected admin/worker routes.
- Use separate least-privilege database roles for reads, ingestion, migrations, and backups.
- Sanitize/encode any external HTML or markup; do not render source content as trusted HTML.
- Keep secrets in environment/secret stores, rotate them, and never log them.
- Encrypt backups, test restoration monthly, and document RPO 24 hours/RTO 8 hours for MVP.
- Monitor connector freshness, failed/quarantined runs, database integrity, latency, capacity, and backup success.

## Launch blockers
Retention, takedown/correction, privacy, source licensing/redistribution, vulnerability disclosure channel, hosting jurisdiction, and operational ownership must be finalized before production. This policy does not authorize implementation of those unresolved decisions.
