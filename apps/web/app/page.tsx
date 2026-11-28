"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { fetchJson, fetchVulnerabilities, type AnalyticsOverview, type PageResponse } from "../lib/api";
import { SearchBar } from "../components/search-bar";
import { SiteFooter, SiteHeader } from "../components/site-header";
import { StatCard } from "../components/ui";
import { VulnerabilityCard } from "../components/vulnerability-card";

type HomeData = {
  recent: PageResponse;
  critical: PageResponse;
  kev: PageResponse;
  overview: AnalyticsOverview;
};

export default function HomePage() {
  const router = useRouter();
  const [data, setData] = useState<HomeData | null>(null);
  const [error, setError] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    const signal = controller.signal;
    Promise.all([
      fetchVulnerabilities(new URLSearchParams({ page_size: "4", sort: "modified" }), signal),
      fetchVulnerabilities(new URLSearchParams({ severity: "CRITICAL", page_size: "3", sort: "modified" }), signal),
      fetchVulnerabilities(new URLSearchParams({ kev: "true", page_size: "3", sort: "modified" }), signal),
      fetchJson<AnalyticsOverview>("/v1/analytics/overview", signal),
    ])
      .then(([recent, critical, kev, overview]) => setData({ recent, critical, kev, overview }))
      .catch((reason: unknown) => {
        if (reason instanceof DOMException && reason.name === "AbortError") return;
        setError(true);
      });
    return () => controller.abort();
  }, []);

  const stats = data
    ? [
        { label: "Indexed CVEs", value: data.overview.total_indexed, note: "Indexed dataset" },
        { label: "Critical severity", value: data.overview.critical, note: "Highest CVSS per CVE" },
        { label: "CISA KEV", value: data.overview.kev_listed, note: "Known exploited" },
        { label: "EPSS observations", value: data.overview.with_epss, note: "Estimated probability" },
      ]
    : [];

  return (
    <>
      <SiteHeader />
      <main>
        <section className="hero">
          <div className="hero-copy">
            <p className="eyebrow">Source-backed vulnerability intelligence</p>
            <h1>
              Know what changed.
              <br />
              <em>Know what matters.</em>
            </h1>
            <p className="hero-lede">
              NexCVE turns public vulnerability records into a traceable intelligence layer —
              severity, exploitation signals, affected products, and the history behind every
              change. No account required.
            </p>
            <SearchBar onSearch={(value) => router.push(`/search?q=${encodeURIComponent(value)}`)} />
            <p className="search-hint">
              Try <button onClick={() => router.push("/search?q=CVE-2024")}>CVE-2024</button> or search
              for a vendor, product, or keyword.
            </p>
            <div className="hero-actions">
              <Link className="button button-primary" href="/search">Browse all vulnerabilities</Link>
              <Link className="button button-quiet" href="/analytics">Open analytics →</Link>
            </div>
          </div>
          <div className="hero-aside" aria-label="Intelligence dimensions covered">
            <div className="signal-line"><span className="signal-pulse" aria-hidden="true" />Live source-backed records</div>
            <div className="hero-radar" aria-hidden="true">
              <div className="hero-radar-grid">
                <span>CVSS</span><span>KEV</span><span>EPSS</span><span>CWE</span>
                <span>CPE</span><span>REF</span>
              </div>
            </div>
            <div className="hero-legend">
              <span>Distinct threat signals</span>
              <span>Preserved provenance</span>
              <span>Historical observations</span>
            </div>
          </div>
        </section>

        <section className="principles" aria-label="Platform principles">
          <div>
            <span className="number">01</span>
            <strong>Traceable by default</strong>
            <p>Every normalized fact stays connected to its source and observation history.</p>
          </div>
          <div>
            <span className="number">02</span>
            <strong>Context over noise</strong>
            <p>See severity, exploitation signals, affected products, and what changed.</p>
          </div>
          <div>
            <span className="number">03</span>
            <strong>Open and explainable</strong>
            <p>Discover public vulnerability intelligence without an account or opaque ranking.</p>
          </div>
        </section>

        <section className="stats-band" aria-labelledby="stats-heading">
          <div className="stats-head">
            <h2 id="stats-heading">Platform statistics</h2>
            <span>Values reflect the indexed dataset, not the whole public corpus.</span>
          </div>
          {error ? (
            <div className="state-card error-state" role="alert">
              <strong>Statistics are unavailable</strong>
              <span>The analytics API could not be reached. Search and profiles may still be available.</span>
            </div>
          ) : (
            <div className="stats-grid" aria-live="polite" aria-busy={!data}>
              {data ? (
                stats.map((stat) => (
                  <StatCard
                    key={stat.label}
                    label={stat.label}
                    value={stat.value.toLocaleString()}
                    note={stat.note}
                  />
                ))
              ) : (
                <p className="stats-loading">Loading indexed dataset statistics…</p>
              )}
            </div>
          )}
        </section>

        <section className="section" aria-labelledby="recent-heading">
          <div className="section-heading">
            <div>
              <p className="eyebrow">Latest signals</p>
              <h2 id="recent-heading">Recently updated intelligence</h2>
            </div>
            <Link className="text-link" href="/search?sort=modified">Explore all vulnerabilities →</Link>
          </div>
          {error && !data ? (
            <div className="state-card error-state" role="alert">
              <strong>Recent records are unavailable</strong>
              <span>Open search to retry when the API is available.</span>
            </div>
          ) : data ? (
            data.recent.items.length ? (
              <div className="results-grid">
                {data.recent.items.map((item) => <VulnerabilityCard key={item.cve_id} item={item} />)}
              </div>
            ) : (
              <div className="state-card"><strong>No indexed records yet</strong><span>Recent vulnerability intelligence will appear once ingestion completes.</span></div>
            )
          ) : (
            <div className="results-grid" aria-busy="true">
              {[1, 2, 3, 4].map((item) => <div className="skeleton-card" key={item} />)}
            </div>
          )}
        </section>

        <section className="section" aria-labelledby="discovery-heading">
          <div className="section-heading">
            <div>
              <p className="eyebrow">Discovery</p>
              <h2 id="discovery-heading">Start from a signal</h2>
            </div>
            <Link className="text-link" href="/analytics">See the full landscape →</Link>
          </div>
          <div className="discovery-grid">
            <Link className="discovery-card" href="/search?severity=CRITICAL&sort=score">
              <span className="kicker">Severity</span>
              <strong>Critical vulnerabilities</strong>
              <p>Records whose highest available CVSS assessment is critical severity.</p>
              <span className="count">
                {data ? `${data.overview.critical.toLocaleString()} critical CVEs →` : "View critical CVEs →"}
              </span>
            </Link>
            <Link className="discovery-card" href="/search?kev=true&sort=modified">
              <span className="kicker">Exploitation</span>
              <strong>CISA KEV listed</strong>
              <p>Vulnerabilities included in CISA&rsquo;s known exploited vulnerabilities catalog.</p>
              <span className="count">
                {data ? `${data.overview.kev_listed.toLocaleString()} KEV-listed CVEs →` : "View KEV-listed CVEs →"}
              </span>
            </Link>
            <Link className="discovery-card" href="/search?sort=score">
              <span className="kicker">Triage</span>
              <strong>Highest CVSS first</strong>
              <p>Sort the indexed dataset by the highest available CVSS base score.</p>
              <span className="count">
                {data ? `${data.overview.with_epss.toLocaleString()} with EPSS observations →` : "View priority records →"}
              </span>
            </Link>
          </div>
        </section>

        <section className="section" aria-labelledby="priority-heading">
          <div className="section-heading">
            <div>
              <p className="eyebrow">Priority watchlist</p>
              <h2 id="priority-heading">Critical severity and known exploitation</h2>
            </div>
          </div>
          {data ? (
            <div className="split-grid">
              <div>
                <div className="stack-head">
                  <h3>Critical severity</h3>
                  <Link className="text-link" href="/search?severity=CRITICAL&sort=score">View all →</Link>
                </div>
                {data.critical.items.length ? (
                  <div className="stack-grid">
                    {data.critical.items.map((item) => <VulnerabilityCard key={item.cve_id} item={item} />)}
                  </div>
                ) : (
                  <div className="state-card"><strong>No critical records indexed</strong><span>Critical severity will appear when upstream assessments are available.</span></div>
                )}
              </div>
              <div>
                <div className="stack-head">
                  <h3>CISA KEV</h3>
                  <Link className="text-link" href="/search?kev=true">View all →</Link>
                </div>
                {data.kev.items.length ? (
                  <div className="stack-grid">
                    {data.kev.items.map((item) => <VulnerabilityCard key={item.cve_id} item={item} />)}
                  </div>
                ) : (
                  <div className="state-card"><strong>No KEV-listed records indexed</strong><span>KEV membership will appear here when source records are available.</span></div>
                )}
              </div>
            </div>
          ) : (
            <div className="split-grid" aria-busy="true">
              <div className="stack-grid">{[1, 2].map((item) => <div className="skeleton-card" key={item} />)}</div>
              <div className="stack-grid">{[1, 2].map((item) => <div className="skeleton-card" key={item} />)}</div>
            </div>
          )}
        </section>
      </main>
      <SiteFooter />
    </>
  );
}
