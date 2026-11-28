"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { fetchJson, fetchVulnerabilities, type AnalyticsOverview, type PageResponse } from "../lib/api";
import { SearchBar } from "../components/search-bar";
import { SiteHeader } from "../components/site-header";
import { VulnerabilityCard } from "../components/vulnerability-card";

export default function HomePage() {
  const router = useRouter();
  const [recent, setRecent] = useState<PageResponse | null>(null);
  const [overview, setOverview] = useState<AnalyticsOverview | null>(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    Promise.all([
      fetchVulnerabilities(new URLSearchParams({ page_size: "4", sort: "modified" }), controller.signal),
      fetchJson<AnalyticsOverview>("/v1/analytics/overview", controller.signal),
    ]).then(([recentValue, overviewValue]) => { setRecent(recentValue); setOverview(overviewValue); }).catch(() => setError(true));
    return () => controller.abort();
  }, []);
  return (
    <>
      <SiteHeader />
      <main>
        <section className="hero">
          <div className="hero-copy">
            <p className="eyebrow">Vulnerability intelligence / 01</p>
            <h1>Know what changed.<br /><em>Know what matters.</em></h1>
            <p className="hero-lede">NexCVE turns public vulnerability records into a clear, traceable intelligence layer — so security teams can move from signal to understanding.</p>
            <SearchBar onSearch={(value) => router.push(`/search?q=${encodeURIComponent(value)}`)} />
            <p className="search-hint">Try <button onClick={() => router.push("/search?q=CVE-2024")}>CVE-2024</button> or search for a vendor, product, or keyword.</p>
          </div>
          <div className="hero-aside" aria-label="Platform principles">
            <div className="signal-line"><span className="signal-pulse" />Live source-backed records</div>
            <div className="hero-grid-mark"><span>CVSS</span><span>KEV</span><span>EPSS</span><span>CWE</span></div>
          </div>
        </section>
        <section className="principles">
          <div><span className="number">01</span><strong>Traceable by default</strong><p>Every normalized fact stays connected to its source and observation history.</p></div>
          <div><span className="number">02</span><strong>Context over noise</strong><p>See severity, exploitation signals, affected products, and what changed.</p></div>
          <div><span className="number">03</span><strong>Open and explainable</strong><p>Discover public vulnerability intelligence without an account or opaque ranking.</p></div>
        </section>
        <section className="home-stats" aria-label="Indexed dataset statistics">
          {overview ? [["Indexed CVEs", overview.total_indexed], ["Critical", overview.critical], ["CISA KEV", overview.kev_listed], ["With EPSS", overview.with_epss]].map(([label, value]) => <div key={String(label)}><span>{label}</span><strong>{Number(value).toLocaleString()}</strong><small>Indexed dataset</small></div>) : <div className="stats-loading">Loading indexed dataset statistics…</div>}
        </section>
        <section className="recent-section">
          <div className="section-heading"><div><p className="eyebrow">Latest signals</p><h2>Recently updated</h2></div><Link className="text-link" href="/search">Explore all vulnerabilities →</Link></div>
          {error ? <div className="state-card error-state"><strong>Recent records are unavailable</strong><span>Open search to retry when the API is available.</span></div> : recent ? <div className="results-grid">{recent.items.map((item) => <VulnerabilityCard key={item.cve_id} item={item} />)}</div> : <div className="results-grid">{[1,2,3,4].map((item) => <div className="skeleton-card" key={item} />)}</div>}
        </section>
      </main>
      <footer className="site-footer"><span>© NexCVE</span><span>Open vulnerability intelligence, grounded in evidence.</span><Link href="/about">Methodology</Link></footer>
    </>
  );
}
