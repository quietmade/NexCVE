"use client";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { fetchJson, type AnalyticsItem, type AnalyticsOverview, type AnalyticsPoint, type EpssAnalytics } from "../lib/api";
import { ErrorState } from "./ui";

function BarList({ items, label }: { items: { name: string; count: number }[]; label: string }) {
  const max = Math.max(...items.map((item) => item.count), 1);
  return (
    <div className="bar-list" aria-label={label} role="list">
      {items.length ? (
        items.map((item) => (
          <div className="bar-row" key={item.name} role="listitem" data-severity={item.name.toUpperCase()}>
            <div><span>{item.name}</span><b>{item.count.toLocaleString()}</b></div>
            <i style={{ width: `${Math.max(3, (item.count / max) * 100)}%` }} aria-hidden="true" />
          </div>
        ))
      ) : (
        <p className="empty-inline">No data is available for the indexed dataset.</p>
      )}
    </div>
  );
}

function Trend({ items, label }: { items: AnalyticsPoint[]; label: string }) {
  if (!items.length) return <p className="empty-inline">No dated observations are available.</p>;
  const max = Math.max(...items.map((item) => item.count), 1);
  const total = items.reduce((sum, item) => sum + item.count, 0);
  const peak = items.reduce((best, item) => (item.count > best.count ? item : best), items[0]);
  return (
    <>
      <div
        className="trend-chart"
        role="img"
        aria-label={`${label}: ${items.length} periods, ${total.toLocaleString()} records, peak ${peak.count.toLocaleString()} in ${peak.period}`}
      >
        {items.map((item) => (
          <div className="trend-column" key={item.period} title={`${item.period}: ${item.count}`}>
            <i style={{ height: `${Math.max(4, (item.count / max) * 100)}%` }} aria-hidden="true" />
            <small aria-hidden="true">{item.period}</small>
          </div>
        ))}
      </div>
      <p className="analytics-note" style={{ marginTop: 12, borderTop: 0, paddingTop: 0 }}>
        Peak {peak.count.toLocaleString()} records · {total.toLocaleString()} total across {items.length} periods
      </p>
    </>
  );
}

export function AnalyticsDashboard() {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const [overview, setOverview] = useState<AnalyticsOverview | null>(null);
  const [severity, setSeverity] = useState<AnalyticsItem[]>([]);
  const [publication, setPublication] = useState<AnalyticsPoint[]>([]);
  const [modification, setModification] = useState<AnalyticsPoint[]>([]);
  const [cwe, setCwe] = useState<AnalyticsItem[]>([]);
  const [vendors, setVendors] = useState<AnalyticsItem[]>([]);
  const [products, setProducts] = useState<AnalyticsItem[]>([]);
  const [epss, setEpss] = useState<EpssAnalytics | null>(null);
  const [error, setError] = useState(false);

  const interval = searchParams.get("interval") || "month";
  const dateQuery = searchParams.toString();

  useEffect(() => {
    const controller = new AbortController();
    const signal = controller.signal;
    Promise.all([
      fetchJson<AnalyticsOverview>(`/v1/analytics/overview?${dateQuery}`, signal),
      fetchJson<{ items: AnalyticsItem[] }>("/v1/analytics/severity", signal),
      fetchJson<{ items: AnalyticsPoint[] }>(`/v1/analytics/publication-trends?interval=${interval}&${dateQuery}`, signal),
      fetchJson<{ items: AnalyticsPoint[] }>(`/v1/analytics/modification-trends?interval=${interval}&${dateQuery}`, signal),
      fetchJson<{ items: AnalyticsItem[] }>("/v1/analytics/cwe", signal),
      fetchJson<{ items: AnalyticsItem[] }>("/v1/analytics/vendors", signal),
      fetchJson<{ items: AnalyticsItem[] }>("/v1/analytics/products", signal),
      fetchJson<EpssAnalytics>("/v1/analytics/epss", signal),
    ])
      .then(([overviewValue, severityValue, publicationValue, modificationValue, cweValue, vendorValue, productValue, epssValue]) => {
        setOverview(overviewValue);
        setSeverity(severityValue.items);
        setPublication(publicationValue.items);
        setModification(modificationValue.items);
        setCwe(cweValue.items);
        setVendors(vendorValue.items);
        setProducts(productValue.items);
        setEpss(epssValue);
        setError(false);
      })
      .catch((reason: unknown) => {
        if (reason instanceof DOMException && reason.name === "AbortError") return;
        setError(true);
      });
    return () => controller.abort();
  }, [interval, dateQuery]);

  const activeFilters = useMemo(() => searchParams.toString(), [searchParams]);

  function setInterval(value: string) {
    const next = new URLSearchParams(activeFilters);
    next.set("interval", value);
    router.push(`${pathname}?${next.toString()}`);
  }

  const kpis = overview
    ? [
        { label: "Indexed CVEs", value: overview.total_indexed },
        { label: "Critical severity", value: overview.critical },
        { label: "High severity", value: overview.high },
        { label: "CISA KEV", value: overview.kev_listed },
        { label: "With EPSS", value: overview.with_epss },
        { label: "Publication dates", value: overview.published_with_dates },
      ]
    : [];

  return (
    <main className="analytics-page">
      <header className="analytics-header">
        <div>
          <p className="eyebrow">NexCVE intelligence / analytics</p>
          <h1>See the landscape.</h1>
          <p>
            Measured vulnerability activity from the indexed NexCVE dataset. Counts are distinct
            CVEs unless a panel states otherwise.
          </p>
        </div>
        <label className="interval-control">
          Trend interval
          <select value={interval} onChange={(event) => setInterval(event.target.value)}>
            <option value="month">Monthly</option>
            <option value="week">Weekly</option>
            <option value="day">Daily</option>
          </select>
        </label>
      </header>

      {error ? (
        <div style={{ marginTop: 24 }}>
          <ErrorState title="Analytics are unavailable">
            The analytics API could not be reached. Search and vulnerability profiles may still be available.
          </ErrorState>
        </div>
      ) : !overview ? (
        <div className="analytics-skeleton" aria-busy="true">Loading analytics…</div>
      ) : (
        <>
          <section className="kpi-grid" aria-label="Overview metrics">
            {kpis.map((kpi) => (
              <div className="kpi-card" key={kpi.label}>
                <span>{kpi.label}</span>
                <strong>{kpi.value.toLocaleString()}</strong>
              </div>
            ))}
          </section>

          <div className="analytics-grid">
            <article className="analytics-card wide">
              <div className="analytics-card-head">
                <div>
                  <h2>Publication trend</h2>
                  <p>Publication date from upstream records, not NexCVE ingestion activity.</p>
                </div>
                <Link href="/search?sort=published">Browse by date →</Link>
              </div>
              <Trend items={publication} label="Publication trend" />
            </article>

            <article className="analytics-card">
              <h2>Severity distribution</h2>
              <p>Distinct CVEs grouped by their highest available CVSS assessment.</p>
              <BarList label="Severity distribution" items={severity} />
            </article>

            <article className="analytics-card">
              <h2>EPSS distribution</h2>
              <p>Estimated exploitation probability. Not confirmed exploitation.</p>
              <BarList
                label="EPSS probability distribution"
                items={epss?.distribution.map((item) => ({ name: item.bucket, count: item.count })) || []}
              />
            </article>

            <article className="analytics-card wide">
              <div className="analytics-card-head">
                <div>
                  <h2>Modification activity</h2>
                  <p>Records with source-reported modification dates.</p>
                </div>
              </div>
              <Trend items={modification} label="Modification trend" />
            </article>

            <article className="analytics-card">
              <div className="analytics-card-head">
                <div>
                  <h2>Common weaknesses</h2>
                  <p>CWE classifications counted per vulnerability relationship.</p>
                </div>
                <Link href="/search">Search →</Link>
              </div>
              <BarList label="CWE distribution" items={cwe} />
            </article>

            <article className="analytics-card">
              <div className="analytics-card-head">
                <div>
                  <h2>Vendors</h2>
                  <p>Vendor relationships in affected-product data.</p>
                </div>
              </div>
              <BarList label="Vendor distribution" items={vendors} />
            </article>

            <article className="analytics-card wide">
              <div className="analytics-card-head">
                <div>
                  <h2>Products</h2>
                  <p>Product relationships in affected-product data. Counts are not installations.</p>
                </div>
              </div>
              <BarList label="Product distribution" items={products} />
            </article>
          </div>

          <p className="analytics-note">
            Severity methodology: {overview.severity_methodology} Vendor and product counts
            represent CVE relationships, not affected installations. Values reflect the indexed
            dataset only.
          </p>
        </>
      )}
    </main>
  );
}
