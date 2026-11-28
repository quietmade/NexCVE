"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { fetchJson, fetchProfile, type HistoryItem, type Profile, type TimelineResponse } from "../../../lib/api";
import { SiteFooter, SiteHeader } from "../../../components/site-header";
import {
  CvssSection,
  CweSection,
  EpssSection,
  IntelligenceSection,
  ProductsSection,
  QualitySection,
  SourcesSection,
  TimelineSection,
} from "../../../components/profile-sections";
import { KevBadge, SeverityBadge } from "../../../components/ui";

const sections = [
  ["cvss", "Severity"],
  ["exploitation", "Exploitation"],
  ["products", "Products"],
  ["cwe", "CWE"],
  ["epss-history", "EPSS history"],
  ["timeline", "Timeline"],
  ["sources", "Sources"],
  ["quality", "Data quality"],
] as const;

export default function VulnerabilityPage({ params }: { params: Promise<{ cve_id: string }> }) {
  const [profile, setProfile] = useState<Profile | null>(null);
  const [timeline, setTimeline] = useState<TimelineResponse | null>(null);
  const [epssHistory, setEpssHistory] = useState<HistoryItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [cveId, setCveId] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    params.then(({ cve_id }) => {
      setCveId(cve_id);
      Promise.all([
        fetchProfile(cve_id),
        fetchJson<TimelineResponse>(`/v1/vulnerabilities/${encodeURIComponent(cve_id)}/timeline`),
        fetchJson<{ items: HistoryItem[] }>(`/v1/vulnerabilities/${encodeURIComponent(cve_id)}/epss-history`),
      ])
        .then(([profileValue, timelineValue, epssValue]) => {
          if (cancelled) return;
          setProfile(profileValue);
          setTimeline(timelineValue);
          setEpssHistory(epssValue.items);
          setError(null);
        })
        .catch((reason: unknown) => {
          if (!cancelled) setError(reason instanceof Error ? reason.message : "Unable to load this profile.");
        });
    });
    return () => {
      cancelled = true;
    };
  }, [params]);

  const currentCvss = profile?.cvss[0] ?? null;
  const kev = profile?.kev[0] ?? null;
  const vendors = Array.from(new Set((profile?.affected_products ?? []).map((item) => item.vendor).filter((value): value is string => Boolean(value))));
  const products = Array.from(new Set((profile?.affected_products ?? []).map((item) => item.product).filter(Boolean)));

  return (
    <>
      <SiteHeader />
      <main className="profile-page">
        <Link className="back-link" href="/search">← Back to search</Link>

        {error ? (
          <div className="state-card error-state" role="alert">
            <strong>{error}</strong>
            <span>
              {cveId ? `${cveId} may not be indexed yet, or the API may be unavailable.` : "Check the identifier or try again later."}
            </span>
            <div className="hero-actions">
              <Link className="button button-primary" href="/search">Search vulnerabilities</Link>
              <Link className="button button-quiet" href="/analytics">Open analytics</Link>
            </div>
          </div>
        ) : !profile ? (
          <div className="state-card" aria-busy="true">Loading vulnerability profile…</div>
        ) : (
          <>
            <header className="profile-hero">
              <div>
                <p className="eyebrow">Vulnerability intelligence profile</p>
                <h1>{profile.cve_id}</h1>
                <div className="card-badges" style={{ marginTop: 16 }}>
                  <SeverityBadge severity={currentCvss?.severity} />
                  <KevBadge listed={profile.kev.length > 0} />
                  {profile.epss && <span className="badge">EPSS {(profile.epss.score * 100).toFixed(1)}%</span>}
                </div>
                <p className="profile-description">
                  {profile.description || "No description is currently available for this record."}
                </p>
                <div className="profile-dates">
                  <span>Published<b>{formatDate(profile.published_at)}</b></span>
                  <span>Modified<b>{formatDate(profile.modified_at)}</b></span>
                  <span>Status<b>{profile.lifecycle_status || "Unavailable"}</b></span>
                </div>
              </div>
              <div className="profile-summary">
                <div>
                  <span>Current CVSS</span>
                  <strong>{currentCvss?.base_score ?? "—"}</strong>
                  <b>{currentCvss?.severity || "Unavailable"}</b>
                </div>
                <div>
                  <span>CISA KEV</span>
                  <strong>{profile.kev.length ? "YES" : "NO"}</strong>
                  <b>{kev ? "Known exploited" : "Not listed"}</b>
                </div>
                <div>
                  <span>EPSS</span>
                  <strong>{profile.epss ? `${(profile.epss.score * 100).toFixed(1)}%` : "—"}</strong>
                  <b>{profile.epss?.percentile != null ? `${(profile.epss.percentile * 100).toFixed(1)}th percentile` : "No observation"}</b>
                </div>
                <div>
                  <span>Sources</span>
                  <strong>{profile.sources.length}</strong>
                  <b>{profile.quality.findings.length} quality findings</b>
                </div>
              </div>
            </header>

            <nav className="profile-nav" aria-label="Profile sections">
              {sections.map(([id, label]) => <a key={id} href={`#${id}`}>{label}</a>)}
            </nav>

            <div className="profile-content">
              <CvssSection profile={profile} />
              <IntelligenceSection profile={profile} />
              <ProductsSection profile={profile} />
              <CweSection profile={profile} />
              <EpssSection history={epssHistory} />
              <TimelineSection timeline={timeline} />
              <SourcesSection profile={profile} />
              <QualitySection profile={profile} />

              <section className="profile-section" id="related">
                <h2>Related discovery</h2>
                <p className="section-intro">
                  Cross-links use attributes present on this record. They indicate shared
                  classification or product data, not an assessed relationship between vulnerabilities.
                </p>
                <div className="crossover">
                  {profile.cwe.slice(0, 4).map((item) => (
                    <Link key={item.id} href={`/search?q=${encodeURIComponent(item.id)}`}>
                      Search {item.id}
                    </Link>
                  ))}
                  {vendors.slice(0, 3).map((vendor) => (
                    <Link key={vendor} href={`/search?q=${encodeURIComponent(vendor)}`}>
                      {vendor} records
                    </Link>
                  ))}
                  {products.slice(0, 3).map((product) => (
                    <Link key={product} href={`/search?q=${encodeURIComponent(product)}`}>
                      {product}
                    </Link>
                  ))}
                  <Link href="/search?kev=true">All KEV-listed vulnerabilities</Link>
                  <Link href="/search?severity=CRITICAL&sort=score">Critical severity records</Link>
                  <Link href="/analytics">Analytics dashboard</Link>
                </div>
                {!profile.cwe.length && !vendors.length && !products.length && (
                  <p className="empty-inline">
                    No CWE or affected-product data is available to build attribute-based cross-links.
                  </p>
                )}
              </section>
            </div>
          </>
        )}
      </main>
      <SiteFooter />
    </>
  );
}

function formatDate(value: string | null | undefined) {
  return value ? new Intl.DateTimeFormat("en", { dateStyle: "medium" }).format(new Date(value)) : "Unavailable";
}
