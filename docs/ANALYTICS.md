# Vulnerability analytics

M5.3 exposes database-backed analytics under `/v1/analytics` and the
responsive `/analytics` frontend route. Aggregations are performed by
`AnalyticsService`; the browser never loads the vulnerability table to
calculate metrics.

## Counting rules

- `total_indexed` counts rows in `vulnerabilities`.
- Severity distribution counts each CVE once using its highest available
  severity rank: Critical, High, Medium, Low, None, then Unrated. Missing
  severity is not treated as Low.
- KEV and EPSS KPIs count distinct CVE IDs with at least one corresponding
  record.
- Publication and modification trends use the respective source-reported
  vulnerability timestamps, exclude null dates, and group in the requested
  day/week/month interval.
- CWE, vendor, and product rankings count distinct vulnerability relationships.
  They do not represent affected installations.
- EPSS distribution uses distinct CVEs per probability bucket; EPSS is an
  estimated probability and not confirmed exploitation.

Endpoints:

- `GET /v1/analytics/overview`
- `GET /v1/analytics/severity`
- `GET /v1/analytics/publication-trends?interval=day|week|month`
- `GET /v1/analytics/modification-trends?interval=day|week|month`
- `GET /v1/analytics/kev`
- `GET /v1/analytics/epss`
- `GET /v1/analytics/cwe?limit=10`
- `GET /v1/analytics/vendors?limit=10`
- `GET /v1/analytics/products?limit=10`

The current implementation uses SQL aggregation and bounded rankings. It does
not add a cache or analytics warehouse; HTTP deployments may add a gateway
cache when freshness requirements permit.

The public dashboard is available at `/analytics`; its overview KPIs are also
used by the homepage and are displayed as unavailable if the API request fails.
