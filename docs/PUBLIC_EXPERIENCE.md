# Public experience

M5.4 unifies the public routes:

- `/` — live indexed-data overview and discovery entry points.
- `/search` — URL-shareable vulnerability search.
- `/analytics` — database-backed analytics.
- `/vulnerabilities/{cve_id}` — provenance-aware intelligence profile.
- `/about` — methodology and limitations.

The shared navigation and footer are keyboard-accessible and responsive. The
homepage statistics come from `/v1/analytics/overview`; failures are shown as
unavailable rather than replaced with hardcoded values. Search and profile
pages preserve their existing API semantics.

`/sitemap.xml` contains only stable public routes and `/robots.txt` excludes no
public product route. The current repository does not define a production
origin, so canonical metadata and sitemap URLs use the documented local origin
until deployment configuration supplies one.

Profile pages use source-specific values and do not convert CVSS, KEV, or EPSS
into one combined score. Public methodology text explains provenance,
historical observations, and known upstream-data limitations.
