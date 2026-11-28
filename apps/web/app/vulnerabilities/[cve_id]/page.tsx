"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { fetchJson, fetchProfile, type HistoryItem, type Profile, type TimelineResponse } from "../../../lib/api";
import { SiteFooter, SiteHeader } from "../../../components/site-header";
import { CvssSection, CweSection, EpssSection, IntelligenceSection, ProductsSection, QualitySection, SourcesSection, TimelineSection } from "../../../components/profile-sections";

const sections = [["cvss", "Severity"], ["exploitation", "Exploitation"], ["products", "Products"], ["cwe", "CWE"], ["epss-history", "EPSS history"], ["timeline", "Timeline"], ["sources", "Sources"], ["quality", "Data quality"]];

export default function VulnerabilityPage({ params }: { params: Promise<{ cve_id: string }> }) {
  const [profile, setProfile] = useState<Profile | null>(null);
  const [timeline, setTimeline] = useState<TimelineResponse | null>(null);
  const [epssHistory, setEpssHistory] = useState<HistoryItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    params.then(({ cve_id }) => Promise.all([
      fetchProfile(cve_id),
      fetchJson<TimelineResponse>(`/v1/vulnerabilities/${encodeURIComponent(cve_id)}/timeline`),
      fetchJson<{ items: HistoryItem[] }>(`/v1/vulnerabilities/${encodeURIComponent(cve_id)}/epss-history`),
    ]).then(([profileValue, timelineValue, epssValue]) => {
      if (!cancelled) { setProfile(profileValue); setTimeline(timelineValue); setEpssHistory(epssValue.items); }
    }).catch((reason: unknown) => { if (!cancelled) setError(reason instanceof Error ? reason.message : "Unable to load this profile."); }));
    return () => { cancelled = true; };
  }, [params]);
  return <><SiteHeader /><main className="profile-page"><Link className="back-link" href="/search">← Back to search</Link>{error ? <div className="state-card error-state" role="alert"><strong>{error}</strong><span>Check the identifier or try again later.</span></div> : !profile ? <div className="state-card">Loading vulnerability profile…</div> : <><header className="profile-hero"><div><p className="eyebrow">Vulnerability intelligence profile</p><h1>{profile.cve_id}</h1><p className="profile-description">{profile.description || "No description is currently available."}</p><div className="profile-dates"><span>Published <b>{formatDate(profile.published_at)}</b></span><span>Modified <b>{formatDate(profile.modified_at)}</b></span><span>Status <b>{profile.lifecycle_status || "Unavailable"}</b></span></div></div><div className="profile-summary">{profile.cvss[0] ? <div><span>Current CVSS</span><strong>{profile.cvss[0].base_score ?? "—"}</strong><b>{profile.cvss[0].severity || "Unavailable"}</b></div> : <div><span>Current CVSS</span><strong>—</strong><b>Unavailable</b></div>}<div><span>CISA KEV</span><strong>{profile.kev.length ? "YES" : "NO"}</strong><b>{profile.kev.length ? "Known exploited" : "Not listed"}</b></div></div></header><nav className="profile-nav" aria-label="Profile sections">{sections.map(([id, label]) => <a key={id} href={`#${id}`}>{label}</a>)}</nav><div className="profile-content"><CvssSection profile={profile} /><IntelligenceSection profile={profile} /><ProductsSection profile={profile} /><CweSection profile={profile} /><EpssSection history={epssHistory} /><TimelineSection timeline={timeline} /><SourcesSection profile={profile} /><QualitySection profile={profile} /></div></>}</main><SiteFooter /></>;
}

function formatDate(value: string | null | undefined) { return value ? new Intl.DateTimeFormat("en", { dateStyle: "medium" }).format(new Date(value)) : "Unavailable"; }
