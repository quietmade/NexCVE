import type { Metadata } from "next";
import { SiteFooter, SiteHeader } from "../../components/site-header";

export const metadata: Metadata = {
  title: "Methodology and data sources",
  description:
    "How NexCVE ingests, normalizes, and attributes public vulnerability data, and how CVSS severity, CISA KEV membership, and FIRST EPSS probability should be interpreted.",
  alternates: { canonical: "/about" },
  openGraph: {
    title: "Methodology and data sources | NexCVE",
    description: "Sources, normalization, provenance, and known limitations behind NexCVE vulnerability intelligence.",
    url: "/about",
  },
};

const dimensions = [
  {
    title: "CVSS severity",
    body: "A technical severity assessment reported by an upstream source. Where multiple assessments coexist, NexCVE keeps each one with its source rather than merging them into a single score.",
  },
  {
    title: "CISA KEV membership",
    body: "Inclusion in CISA's Known Exploited Vulnerabilities catalog. Membership is a catalog fact reported by CISA, not an independent NexCVE determination that exploitation occurred.",
  },
  {
    title: "FIRST EPSS probability",
    body: "An estimated probability of exploitation in the near term. It is a model output, not a confirmed exploitation event, and it is presented as a separate signal.",
  },
];

const sections = [
  {
    title: "What NexCVE does",
    body: [
      "NexCVE indexes public vulnerability records and presents them as browsable intelligence: identifiers, descriptions, severity assessments, affected products, exploitation signals, source references, and recorded history.",
      "The platform is public and account-free. It does not scan systems, assert that a vulnerability affects a specific deployment, or provide remediation advice beyond what sources report.",
    ],
  },
  {
    title: "Data sources",
    body: [
      "Records are derived from public upstream sources including the CVE List, NVD, the CISA KEV catalog, and FIRST EPSS observations. Each observation is stored with the source it came from.",
      "Upstream coverage and freshness vary. NexCVE reports what the indexed data contains and marks values that are not available rather than substituting estimates.",
    ],
  },
  {
    title: "Normalization",
    body: [
      "Source records are normalized into a shared structure so they can be searched and compared. Normalization does not overwrite the original observation: raw records, assertions, and their versions remain traceable to what was received.",
      "Where sources disagree, the disagreement is preserved. NexCVE does not silently choose a winner or claim that one source is universally authoritative.",
    ],
  },
  {
    title: "Provenance and history",
    body: [
      "Every displayed fact is connected to a source observation at field and relationship level. Timeline events record source-reported changes and observation times where available.",
      "History makes it possible to see how a record changed, not just what it says today. Absent or incomplete historical coverage is shown as absent, not inferred.",
    ],
  },
  {
    title: "Data quality",
    body: [
      "Quality findings identify missing or inconsistent fields, such as absent descriptions, dates, or product data. Completeness percentages describe evidence coverage, not confidence that a vulnerability is exploitable.",
      "An empty value means the indexed dataset has no observation for that field. It is not proof that the field does not exist upstream.",
    ],
  },
  {
    title: "Known limitations",
    body: [
      "Upstream descriptions, CPE applicability, affected versions, and dates can be incomplete, delayed, or inconsistent. An unlisted product is not inferred to be unaffected.",
      "EPSS scores and KEV membership change over time. Cached or historical views may not reflect the most recent upstream publication.",
      "NexCVE does not independently validate every upstream claim. Where a statement is source-reported, it is presented as such.",
    ],
  },
];

export default function AboutPage() {
  return (
    <>
      <SiteHeader />
      <main className="methodology-page">
        <header className="methodology-intro">
          <p className="eyebrow">About NexCVE</p>
          <h1>Evidence before certainty.</h1>
          <p className="methodology-lede">
            NexCVE organizes public vulnerability intelligence so that security teams can
            understand what was reported, by whom, and how the record changed over time — without
            collapsing distinct signals into a single opaque score.
          </p>
          <div className="methodology-meta">
            <span>Public and account-free</span>
            <span>Source-attributed</span>
            <span>Historical observations</span>
            <span>No automated scanning</span>
          </div>
        </header>

        <section aria-labelledby="dimensions-heading" style={{ marginTop: 56, maxWidth: 1000 }}>
          <h2 id="dimensions-heading" style={{ margin: "0 0 8px", fontSize: "1.15rem" }}>
            Three distinct dimensions
          </h2>
          <p className="muted" style={{ maxWidth: 720 }}>
            Severity, catalog membership, and exploitation probability answer different questions
            and are never substituted for one another.
          </p>
          <div className="methodology-grid" style={{ marginTop: 20 }}>
            {dimensions.map((dimension) => (
              <section key={dimension.title}>
                <h2>{dimension.title}</h2>
                <p>{dimension.body}</p>
              </section>
            ))}
          </div>
        </section>

        <div className="methodology-grid">
          {sections.map((section) => (
            <section key={section.title}>
              <h2>{section.title}</h2>
              {section.body.map((paragraph) => <p key={paragraph}>{paragraph}</p>)}
            </section>
          ))}
        </div>

        <p className="analytics-note" style={{ maxWidth: 1000 }}>
          Source names and references are attributed to their publishers. NexCVE preserves
          applicable notices supplied with upstream data and does not relicense third-party
          vulnerability records. This page describes how the platform treats data; it is not a
          claim of independent verification or complete coverage.
        </p>
      </main>
      <SiteFooter />
    </>
  );
}
