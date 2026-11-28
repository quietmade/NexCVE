# NexCVE Intelligence Interface 2.0 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Restyle all five public NexCVE pages into a cohesive dark-first cybersecurity intelligence interface while preserving existing routes, API integrations, URL state, provenance, and SEO behavior.

**Architecture:** Keep the current Next.js App Router and dependency-free CSS architecture. Establish shared design tokens and shell primitives in the existing frontend, then incrementally restyle the homepage, search, analytics, profile, and methodology pages without changing their data contracts.

**Tech Stack:** Next.js 16, React 19, TypeScript, existing CSS/Tailwind entrypoint, current centralized API client.

**Spec:** `docs/superpowers/specs/2026-11-28-frontend-intelligence-interface-design.md`

## Global Constraints

- Preserve all existing routes and API behavior.
- Do not modify backend behavior, add dependencies, or introduce infrastructure.
- Preserve source attribution, historical evidence, URL-synchronized search state, and explicit unavailable states.
- Use semantic HTML, visible focus states, responsive layouts, and reduced-motion support.
- Do not fabricate vulnerability intelligence or hardcode live-looking statistics.
- Do not modify Agent Skills, OpenCode configuration, or unrelated files.

## Review Focus

- **API failure versus empty data:** pages must show an error state, not an empty dataset, when requests fail; test through existing client error paths.
- **Search URL state:** changing filters, sorting, pagination, and clearing filters must preserve the existing query contract; exercise SearchPage URL updates.
- **Missing enrichment:** profiles and analytics must render unavailable/empty values distinctly from zero; exercise absent CVSS, KEV, EPSS, CWE, and references.
- **Responsive navigation:** mobile menu must be keyboard-operable and close after navigation; test semantic buttons, `aria-expanded`, and active links.
- **Accessibility and motion:** focus indicators, non-color labels, chart text alternatives, and reduced-motion behavior must remain present after restyling; verify with lint/build and targeted markup review.

---

### Task 1: Establish the dark design system and shared shell

**Files:**
- Modify: `apps/web/app/globals.css`
- Modify: `apps/web/components/site-header.tsx`
- Modify: `apps/web/app/layout.tsx`
- Test/verify: `apps/web` typecheck and lint

**Interfaces:**
- Consumes: Existing route paths and `usePathname` navigation state.
- Produces: Shared dark tokens, surfaces, typography, controls, focus states, responsive navigation, footer, and reduced-motion behavior used by every page.

- [ ] **Step 1: Define visual tokens in `globals.css`**

Add charcoal page/surface colors, cyan/blue accents, muted text, borders,
severity colors, shadows, spacing, radii, and typography tokens. Replace the
current light-first defaults while retaining existing class names where
possible.

- [ ] **Step 2: Restyle the shared header/footer**

Keep `SiteHeader` and `SiteFooter` APIs unchanged. Preserve active route
indicators, mobile menu semantics, keyboard focus, and close-on-navigation
behavior. Use the new tokens and provide visible active/focus states.

- [ ] **Step 3: Add shared interaction/accessibility styles**

Style buttons, inputs, selects, links, tables, loading states, empty/error
states, and `prefers-reduced-motion: reduce` without adding a CSS framework or
component dependency.

- [ ] **Step 4: Verify the shell**

Run:

```bash
npm run typecheck:web
npm run lint:web
```

Expected: no TypeScript errors and no ESLint errors.

---

### Task 2: Restyle the homepage around intelligence discovery

**Files:**
- Modify: `apps/web/app/page.tsx`
- Modify: `apps/web/components/search-bar.tsx`
- Modify: `apps/web/components/vulnerability-card.tsx`
- Modify: `apps/web/components/site-header.tsx` only if shell integration requires it
- Test/verify: existing frontend build

**Interfaces:**
- Consumes: `fetchVulnerabilities`, analytics overview response, existing search navigation.
- Produces: Dark premium hero, live API-backed KPI strip, recent intelligence cards, and Search/Analytics entry points.

- [ ] **Step 1: Preserve the homepage data contract**

Keep the existing recent-vulnerability and overview requests, abort behavior,
and failure state. Ensure the statistics remain derived from
`/v1/analytics/overview`; never add placeholder values.

- [ ] **Step 2: Recompose the hero**

Use a restrained dark hero with a clear NexCVE explanation, prominent search,
an Analytics secondary action, and compact product signal indicators. Keep
search submission and example query behavior unchanged.

- [ ] **Step 3: Recompose live statistics and discovery panels**

Present indexed CVEs, critical, KEV, and EPSS values as compact KPI cards.
Add clear labels explaining that values represent the indexed dataset. Keep
recent results and unavailable/error/loading states.

- [ ] **Step 4: Verify homepage behavior/build**

Run:

```bash
npm run typecheck:web
npm run lint:web
npm run build:web
```

Expected: successful checks and routes still include `/`.

---

### Task 3: Restyle search and reusable result primitives

**Files:**
- Modify: `apps/web/components/search-page.tsx`
- Modify: `apps/web/components/search-bar.tsx`
- Modify: `apps/web/components/search-results.tsx`
- Modify: `apps/web/components/vulnerability-card.tsx`
- Modify: `apps/web/app/search/page.tsx`

**Interfaces:**
- Consumes: Existing `fetchVulnerabilities` response and URL query state.
- Produces: Dark search workspace, refined filter controls, consistent result cards, clear/reset controls, and accessible pagination.

- [ ] **Step 1: Preserve URL synchronization**

Keep `q`, `cve_id`, severity, KEV, sort, page, and other existing query
parameters unchanged. Ensure reset removes filters and resets the page.

- [ ] **Step 2: Improve search composition**

Group search input and filters into a responsive panel. Add active-filter
visual treatment based only on current URL state. Keep backend filtering as the
single source of truth.

- [ ] **Step 3: Improve result presentation**

Use dark cards with readable CVE identity, description, dates, severity/KEV
indicators where available, and clear profile links. Keep empty, loading, and
API failure states distinct.

- [ ] **Step 4: Verify search behavior**

Run frontend typecheck, lint, and build. Review generated route `/search` and
confirm direct query-string navigation remains valid.

---

### Task 4: Restyle analytics dashboard and accessible visualizations

**Files:**
- Modify: `apps/web/components/analytics-dashboard.tsx`
- Modify: `apps/web/app/analytics/page.tsx`
- Modify: `apps/web/lib/api.ts` only if presentation types need clarification

**Interfaces:**
- Consumes: Existing analytics API response types and interval URL state.
- Produces: Premium dark dashboard cards, chart panels, rankings, accessible chart labels, and consistent loading/error/empty states.

- [ ] **Step 1: Preserve analytics requests and query state**

Keep all existing `/v1/analytics/*` endpoints, interval query behavior, abort
handling, and response semantics unchanged.

- [ ] **Step 2: Recompose KPI and chart surfaces**

Create a visually consistent dashboard grid with hierarchy between overview
KPIs, trends, severity, EPSS, CWE, vendor, and product panels. Use restrained
cyan/blue chart colors and retain text labels/tooltips as non-color
alternatives.

- [ ] **Step 3: Refine empty/loading/error behavior**

Ensure a zero-data response is rendered as an empty state and request failure
as an error state. Do not add polling or fabricated fallback data.

- [ ] **Step 4: Verify analytics**

Run typecheck, lint, and production build; confirm `/analytics` remains
discoverable from the shared navigation.

---

### Task 5: Restyle vulnerability profiles and methodology

**Files:**
- Modify: `apps/web/app/vulnerabilities/[cve_id]/page.tsx`
- Modify: `apps/web/components/profile-sections.tsx`
- Modify: `apps/web/app/vulnerabilities/[cve_id]/layout.tsx`
- Modify: `apps/web/app/about/page.tsx`
- Modify: `apps/web/app/not-found.tsx`

**Interfaces:**
- Consumes: Existing `Profile`, timeline, EPSS history, quality, source, and metadata contracts.
- Produces: Professional report layout with provenance, severity, exploitation, products, history, quality, methodology, and error states.

- [ ] **Step 1: Preserve profile fetches and metadata**

Keep the three profile/history requests, abort/cancellation behavior, dynamic
metadata, canonical URL, and Open Graph behavior unchanged.

- [ ] **Step 2: Recompose profile header and sections**

Use a dark report header with CVE identity, severity, KEV, dates, and source
signals. Restyle CVSS, exploitation, product, CWE, EPSS, timeline, source, and
quality sections without changing their displayed semantics.

- [ ] **Step 3: Improve evidence readability**

Use layered evidence panels, compact provenance labels, readable tables,
expandable timeline detail, and explicit unavailable states. Preserve safe
external-link attributes.

- [ ] **Step 4: Restyle methodology and not-found pages**

Apply the same dark shell and typography to `/about` and the custom 404 page.
Keep methodology claims limited to documented source/provenance behavior.

- [ ] **Step 5: Verify profiles**

Run typecheck, lint, build, and inspect profile route metadata in the generated
application output.

---

### Task 6: Final responsive/accessibility review and publication verification

**Files:**
- Modify only files required by review findings.
- Test: all existing backend/frontend checks

- [ ] **Step 1: Inspect the complete diff**

Confirm only intended frontend, documentation, and design-spec files changed.
Check for secrets, generated artifacts, backend modifications, and accidental
API changes.

- [ ] **Step 2: Run all verification**

```bash
npm run typecheck:web
npm run lint:web
npm run build:web
git diff --check
```

Also run the existing backend regression, Ruff, Python compilation, and
Alembic consistency checks if shared imports or backend-adjacent files were
modified.

- [ ] **Step 3: Verify responsive/accessibility behavior**

Use available browser/build tooling to inspect desktop, tablet, and mobile
layouts; verify keyboard navigation, focus visibility, semantic headings,
non-color labels, reduced-motion styles, and no horizontal overflow.

- [ ] **Step 4: Commit and push**

```bash
git add <intended-frontend-files>
git commit -m "feat(ui): introduce NexCVE intelligence interface 2.0"
git push origin main
```

Verify `origin/main` points to the commit and inspect the resulting GitHub
Actions workflow.
