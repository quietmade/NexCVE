# NexCVE Intelligence Interface 2.0

## Intent

Transform the existing functional Next.js public experience into a premium,
dark-first cybersecurity intelligence product without changing backend
behavior, API contracts, routes, or source-data semantics.

## Goals

- Establish a coherent dark visual system with charcoal surfaces, restrained
  cyan/blue accents, subtle borders, strong typography, and clear hierarchy.
- Restyle Home, Search, Analytics, Vulnerability Profile, and Methodology pages.
- Improve shared navigation, responsive behavior, keyboard accessibility, focus
  states, reduced-motion behavior, and loading/error/empty states.
- Preserve live API-backed statistics, search URL synchronization, profile
  provenance, analytics semantics, SEO metadata, sitemap, and robots behavior.
- Keep charts accessible through labels and textual/table alternatives.

## Non-goals

- No backend changes or new API endpoints.
- No database migrations or data-model changes.
- No new UI/chart dependencies.
- No authentication, accounts, deployment, analytics infrastructure, or
  fabricated data.
- No full rewrite of existing page behavior.

## Constraints

- Use the current Next.js/React application and CSS system.
- Preserve existing routes:
  `/`, `/search`, `/analytics`, `/about`,
  `/vulnerabilities/[cve_id]`.
- Preserve environment-based API configuration.
- Preserve source attribution, historical evidence, and explicit unavailable
  states.
- Do not modify agent skills, OpenCode configuration, or unrelated files.

## Approach

### Selected: incremental restyle

Refine the existing shared components and CSS tokens first, then apply the
system to each page. Existing API clients, data-fetching logic, URL state,
route metadata, and response types remain the source of behavior. This is
preferred over a component-library introduction because the project has a
small dependency-free frontend and the milestone is visual/product polish.

### Rejected alternatives

- A new component library would add dependency and abstraction overhead without
  solving a current functional problem.
- Independent page rewrites would duplicate layout and state patterns and make
  consistency harder to maintain.

## Design

### Shared system

- Define dark theme tokens for page background, elevated surfaces, borders,
  primary text, muted text, cyan/blue accents, severity states, and focus.
- Add reusable shell styles for navigation, footer, page headers, cards, KPI
  tiles, badges, tables, empty/error states, and pagination.
- Use semantic HTML, visible focus rings, keyboard-operable controls, and a
  reduced-motion media rule.

### Pages

- **Home:** distinctive dark hero with prominent search, secondary analytics
  action, live overview KPIs, recent intelligence, and priority discovery
  links. Statistics remain API-backed and show unavailable states on failure.
- **Search:** dark workspace with refined controls, filter grouping, result
  cards, severity/KEV markers, URL-preserved state, and responsive filters.
- **Analytics:** premium dashboard grid using current analytics endpoints;
  preserve accessible textual chart summaries and empty states.
- **Profile:** intelligence-report layout with prominent CVE/severity header,
  CVSS/CWE/product/KEV/EPSS/timeline/provenance/quality panels.
- **Methodology:** readable dark documentation page explaining sources,
  normalization, provenance, distinct CVSS/KEV/EPSS meaning, and limitations.

### SEO and navigation

Preserve dynamic profile metadata, canonical URLs, Open Graph metadata,
sitemap, and robots routes. Add active navigation states and consistent footer
coverage without indexing parameter-heavy search URLs.

## Verification

- Run frontend typecheck, ESLint, and production build.
- Run backend regression, Ruff, compilation, Alembic consistency, and
  `git diff --check` because shared app imports and API-adjacent files are
  touched only if necessary.
- Inspect the final diff for secrets, generated artifacts, and unintended
  backend changes.
- Use available browser/build checks for responsive and accessibility behavior;
  do not claim full WCAG compliance without a dedicated audit.
