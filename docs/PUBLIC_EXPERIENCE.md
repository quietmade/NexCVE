# Public experience

## Routes

- `/` — live indexed-data overview, recent intelligence, and priority discovery.
- `/search` — URL-shareable vulnerability search with backend filtering.
- `/analytics` — database-backed analytics dashboard.
- `/vulnerabilities/{cve_id}` — provenance-aware intelligence profile.
- `/about` — methodology, sources, and known limitations.
- `/_not-found` — custom 404.

The shared header and footer are keyboard-accessible and responsive. Active
navigation uses `aria-current="page"`. The homepage statistics come from
`/v1/analytics/overview`; failures are shown as unavailable rather than
replaced with hardcoded values. Critical and KEV homepage panels use the
existing `/v1/vulnerabilities` filters, so no additional endpoints exist.

Search keeps its query string as the single source of truth. The page renders
results only from backend responses, and the filter panel never performs
client-side filtering. Invalid or empty searches render an empty state;
request failures render an error state that is visually distinct from an
empty dataset.

Profile pages use source-specific values and do not convert CVSS, KEV, or EPSS
into one combined score. Attribute-based cross-links are limited to data present
on the record: shared CWE classifications, vendor/product relationships, and
KEV status.

## Design system

`apps/web/app/globals.css` is the single design system for the public
application. It defines dark-first tokens (charcoal surfaces, layered borders,
cyan/blue accents, severity colors) and shared primitives used by every route:
header, footer, buttons, badges, cards, KPI tiles, panels, tables, filter rail,
pagination, loading skeletons, empty states, and error states.

Reusable presentational components live in `apps/web/components/ui.tsx`
(`SeverityBadge`, `KevBadge`, `StatCard`, `SectionHeading`, `EmptyState`,
`ErrorState`). No CSS framework or chart library was added; charts are
accessible CSS bar and trend visualizations with textual summaries.

Reduced-motion preferences disable transitions and smooth scrolling. Focus
indicators are visible on links, buttons, inputs, selects, and summaries.

## SEO

- Page metadata, canonical URLs, Open Graph, and Twitter card fields are set per
  route; CVE profile metadata is generated from the identifier.
- `app/sitemap.ts` lists only stable public routes.
- `app/robots.ts` allows public routes and disallows parameterized `/search?`
  URLs so search result permutations are not index targets.
- `apps/web/lib/site.ts` resolves the public origin from
  `NEXT_PUBLIC_NEXCVE_SITE_URL`. The repository does not define a production
  domain, so builds fall back to the documented local origin until deployment
  configuration supplies one.

## Performance and caching

Pages fetch from the existing API clients; no polling is added. The homepage
loads its overview and discovery panels once per mount and aborts requests on
unmount. Analytics re-fetches only when the trend interval or filters change.
Dynamic vulnerability profiles remain dynamically rendered. No client-side
data cache, Redis, or CDN dependency was introduced.

## Known limitations

- No automated accessibility audit was run; compliance with WCAG is not claimed.
- Responsive behavior was reviewed through CSS breakpoints and layout structure
  rather than a full browser device matrix.
- Upstream coverage, descriptions, affected products, and dates can be
  incomplete; the interface labels unavailable and empty values explicitly.
