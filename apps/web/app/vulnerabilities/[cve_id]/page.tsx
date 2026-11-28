"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { SiteHeader } from "../../../components/site-header";

type Profile = {
  cve_id: string;
  description: string | null;
  published_at: string | null;
  modified_at: string | null;
  lifecycle_status: string | null;
  cvss: { version: string; base_score: number | null; severity: string | null }[];
  cwe: { id: string; name: string | null; description: string | null }[];
  affected_products: { vendor: string | null; product: string; version: string | null; status: string }[];
  kev: unknown[];
  epss: { score: number; percentile: number | null } | null;
  references: { url: string; source_name: string | null }[];
};

export default function VulnerabilityPage({ params }: { params: Promise<{ cve_id: string }> }) {
  const [profile, setProfile] = useState<Profile | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    params.then(({ cve_id }) =>
      fetch(`${process.env.NEXT_PUBLIC_NEXCVE_API_URL ?? "http://localhost:8000"}/v1/vulnerabilities/${cve_id}`)
        .then((response) => {
          if (!response.ok) throw new Error(response.status === 404 ? "CVE not found." : "Unable to load this profile.");
          return response.json() as Promise<Profile>;
        })
        .then((value) => { if (!cancelled) setProfile(value); })
        .catch((reason: unknown) => { if (!cancelled) setError(reason instanceof Error ? reason.message : "Unable to load this profile."); }),
    );
    return () => { cancelled = true; };
  }, [params]);
  return <><SiteHeader /><main className="page-shell"><Link className="back-link" href="/search">← Back to search</Link>{error ? <div className="state-card error-state"><strong>{error}</strong><span>Check the identifier or try again later.</span></div> : !profile ? <div className="state-card">Loading vulnerability profile…</div> : <article className="profile"><div className="profile-header"><p className="eyebrow">Vulnerability profile</p><h1>{profile.cve_id}</h1><p className="profile-description">{profile.description || "No description is currently available."}</p><div className="card-meta"><span>Published {formatDate(profile.published_at)}</span><span>Updated {formatDate(profile.modified_at)}</span><span>{profile.lifecycle_status || "Status unavailable"}</span></div></div><div className="profile-grid"><section className="profile-section"><h2>Risk signals</h2><div className="signal-cards">{profile.cvss.map((metric) => <div className="signal-card" key={metric.version}><span>CVSS {metric.version}</span><strong>{metric.base_score ?? "—"}</strong><small>{metric.severity || "Severity unavailable"}</small></div>)}{profile.epss && <div className="signal-card"><span>EPSS probability</span><strong>{(profile.epss.score * 100).toFixed(1)}%</strong><small>Percentile unavailable</small></div>}{profile.kev.length > 0 && <div className="signal-card signal-alert"><span>CISA KEV</span><strong>Listed</strong><small>Known exploited vulnerability</small></div>}</div></section><section className="profile-section"><h2>Weaknesses</h2>{profile.cwe.length ? <ul className="detail-list">{profile.cwe.map((item) => <li key={item.id}><strong>{item.id}</strong><span>{item.name || item.description || "Classification"}</span></li>)}</ul> : <p className="muted">No CWE classification available.</p>}</section><section className="profile-section profile-wide"><h2>Affected products</h2>{profile.affected_products.length ? <ul className="detail-list">{profile.affected_products.map((item, index) => <li key={`${item.product}-${index}`}><strong>{item.vendor || "Unknown vendor"} / {item.product}</strong><span>{item.version || item.status}</span></li>)}</ul> : <p className="muted">No affected product data available.</p>}</section><section className="profile-section profile-wide"><h2>References</h2>{profile.references.length ? <ul className="detail-list">{profile.references.map((item) => <li key={item.url}><a className="reference-link" href={item.url} target="_blank" rel="noreferrer">{item.source_name || item.url}<span>↗</span></a></li>)}</ul> : <p className="muted">No references available.</p>}</section></div></article>}</main></>;
}

function formatDate(value: string | null) {
  return value ? new Intl.DateTimeFormat("en", { dateStyle: "medium" }).format(new Date(value)) : "—";
}
