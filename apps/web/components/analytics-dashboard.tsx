"use client";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { fetchJson, type AnalyticsItem, type AnalyticsOverview, type AnalyticsPoint, type EpssAnalytics } from "../lib/api";

function BarList({ items, label }: { items: { name: string; count: number }[]; label: string }) {
  const max = Math.max(...items.map((item) => item.count), 1);
  return <div className="bar-list" aria-label={label}>{items.length ? items.map((item) => <div className="bar-row" key={item.name}><div><span>{item.name}</span><b>{item.count.toLocaleString()}</b></div><i style={{ width: `${Math.max(3, item.count / max * 100)}%` }} /></div>) : <p className="empty-inline">No data is available.</p>}</div>;
}
function Trend({ items }: { items: AnalyticsPoint[] }) {
  const max = Math.max(...items.map((item) => item.count), 1);
  return items.length ? <div className="trend-chart" role="img" aria-label="Vulnerability publication trend">{items.map((item) => <div className="trend-column" key={item.period} title={`${item.period}: ${item.count}`}><i style={{ height: `${Math.max(4, item.count / max * 100)}%` }} /><small>{item.period}</small></div>)}</div> : <p className="empty-inline">No dated observations are available.</p>;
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
    Promise.all([
      fetchJson<AnalyticsOverview>(`/v1/analytics/overview?${dateQuery}`, controller.signal),
      fetchJson<{ items: AnalyticsItem[] }>("/v1/analytics/severity", controller.signal),
      fetchJson<{ items: AnalyticsPoint[] }>(`/v1/analytics/publication-trends?interval=${interval}&${dateQuery}`, controller.signal),
      fetchJson<{ items: AnalyticsPoint[] }>(`/v1/analytics/modification-trends?interval=${interval}&${dateQuery}`, controller.signal),
      fetchJson<{ items: AnalyticsItem[] }>("/v1/analytics/cwe", controller.signal),
      fetchJson<{ items: AnalyticsItem[] }>("/v1/analytics/vendors", controller.signal),
      fetchJson<{ items: AnalyticsItem[] }>("/v1/analytics/products", controller.signal),
      fetchJson<EpssAnalytics>("/v1/analytics/epss", controller.signal),
    ]).then(([overviewValue, severityValue, publicationValue, modificationValue, cweValue, vendorValue, productValue, epssValue]) => {
      setOverview(overviewValue); setSeverity(severityValue.items); setPublication(publicationValue.items); setModification(modificationValue.items); setCwe(cweValue.items); setVendors(vendorValue.items); setProducts(productValue.items); setEpss(epssValue);
    }).catch(() => setError(true));
    return () => controller.abort();
  }, [interval, dateQuery]);
  const activeFilters = useMemo(() => searchParams.toString(), [searchParams]);
  function setInterval(value: string) { const next = new URLSearchParams(activeFilters); next.set("interval", value); router.push(`${pathname}?${next}`); }
  return <main className="analytics-page"><header className="analytics-header"><div><p className="eyebrow">NexCVE intelligence / 03</p><h1>See the landscape.</h1><p>Measured vulnerability activity from the indexed NexCVE dataset. Counts are distinct CVEs unless noted.</p></div><label className="interval-control">Trend interval<select value={interval} onChange={(event) => setInterval(event.target.value)}><option value="month">Monthly</option><option value="week">Weekly</option><option value="day">Daily</option></select></label></header>{error ? <div className="state-card error-state"><strong>Analytics are unavailable</strong><span>Check that the API is running and try again.</span></div> : !overview ? <div className="analytics-skeleton">Loading analytics…</div> : <><section className="kpi-grid">{[["Indexed CVEs", overview.total_indexed], ["Critical", overview.critical], ["High", overview.high], ["CISA KEV", overview.kev_listed], ["With EPSS", overview.with_epss], ["Published dates", overview.published_with_dates]].map(([label, value]) => <div className="kpi-card" key={String(label)}><span>{label}</span><strong>{Number(value).toLocaleString()}</strong></div>)}</section><section className="analytics-grid"><article className="analytics-card wide"><div className="analytics-card-head"><div><h2>Publication trend</h2><p>Publication date, not ingestion activity.</p></div><Link href="/search">Browse records →</Link></div><Trend items={publication} /></article><article className="analytics-card"><h2>Severity distribution</h2><p>Distinct CVEs grouped by available assessment.</p><BarList label="Severity distribution" items={severity.map((item) => ({ ...item, name: item.name }))} /></article><article className="analytics-card wide"><div className="analytics-card-head"><div><h2>Modification activity</h2><p>Records with source-reported modification dates.</p></div></div><Trend items={modification} /></article><article className="analytics-card"><h2>EPSS distribution</h2><p>Estimated probability, not confirmed exploitation.</p><BarList label="EPSS probability distribution" items={epss?.distribution.map((item) => ({ name: item.bucket, count: item.count })) || []} /></article><article className="analytics-card"><h2>Common weaknesses</h2><BarList label="CWE distribution" items={cwe} /></article><article className="analytics-card"><h2>Vendors</h2><BarList label="Vendor distribution" items={vendors} /></article><article className="analytics-card"><h2>Products</h2><BarList label="Product distribution" items={products} /></article></section><p className="analytics-note">Severity methodology: {overview.severity_methodology} Vendor and product counts represent CVE relationships, not affected installations.</p></>}</main>;
}
