# Timeline and Change Intelligence

M4.6 provides deterministic timeline events linked to vulnerabilities, sources,
and raw observations. `event_key` is unique per vulnerability, so replaying the
same observation does not create another event. `event_at` stores the
source-reported time when available; `observed_at` stores NexCVE observation
time separately. Existing historical values remain in observations, assertions,
assertion versions, and normalized revisions.

The query service supports timeline filtering by event type, source, date range,
stable chronological ordering, and bounded pagination. It also exposes
revision, CVSS, KEV, EPSS, and source-comparison queries. Source comparison
returns source-reported assertions and does not apply a universal source
ranking.

Public routes are:

- `GET /v1/vulnerabilities/{cve_id}/timeline`
- `GET /v1/vulnerabilities/{cve_id}/revisions`
- `GET /v1/vulnerabilities/{cve_id}/cvss-history`
- `GET /v1/vulnerabilities/{cve_id}/kev-history`
- `GET /v1/vulnerabilities/{cve_id}/epss-history`
- `GET /v1/vulnerabilities/{cve_id}/source-comparison?field=...`

Events are created only from accepted source observations. Missing source data
does not create a removal event.

## M4.7 quality and reconciliation

Quality evaluation is read-only and never repairs source evidence. Findings use
stable rule identifiers and `error`, `warning`, or `info` severity. Completeness
reports each required CVE field separately; source coverage reports distinct
observed sources and observation count; freshness reports the latest stored
observation timestamp and is unavailable when no observation exists. No
universal source ranking or aggregate score is inferred.

M4.7 routes:

- `GET /v1/vulnerabilities/{cve_id}/quality`
- `GET /v1/vulnerabilities/{cve_id}/quality/findings`
- `GET /v1/vulnerabilities/{cve_id}/quality/reconciliation?field=...`
- `GET /v1/vulnerabilities/{cve_id}/quality/completeness`

Reconciliation normalizes only harmless whitespace and case differences for
text comparison. Missing values are omitted rather than treated as conflicts;
reported contributions remain source-specific.
