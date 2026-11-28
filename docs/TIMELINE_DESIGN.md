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
