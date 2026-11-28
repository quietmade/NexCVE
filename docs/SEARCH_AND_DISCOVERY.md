# Search and discovery

M5.1 adds the public Next.js experience at `/` and `/search`. The search page
uses `GET /v1/vulnerabilities` and keeps query, filters, sort, and page in the
URL so searches can be shared and restored with browser navigation.

Supported search parameters are:

- `q` — case-insensitive CVE identifier or description search.
- `cve_id`, `severity`, `kev`, `cwe`, `vendor`, and `product`.
- `published_from`, `published_to`, `modified_from`, and `modified_to`.
- `sort=modified|published|score|cve_id`.
- `page` and `page_size` (maximum 100).

The frontend reads `NEXT_PUBLIC_NEXCVE_API_URL`, defaulting to
`http://localhost:8000`. This is an origin, not a credential. The interface
uses real API responses and shows loading, empty, and failure states; it does
not fabricate aggregate statistics.

Run locally with the API and web app in separate terminals:

```bash
uvicorn nexcve_api.main:app --app-dir apps/api/src --reload
npm run dev:web
```

The API remains the source of truth. Search results are bounded and ordered
deterministically by the selected sort plus CVE identifier.

Profile pages at `/vulnerabilities/{cve_id}` provide dynamic titles,
descriptions, canonical URLs, and Open Graph metadata derived from the CVE
identifier. Profile sections fetch only normalized public API responses;
historical and quality data remain explicitly source-attributed.

The analytics dashboard is available at `/analytics` and its aggregation
semantics are documented in `docs/ANALYTICS.md`.
