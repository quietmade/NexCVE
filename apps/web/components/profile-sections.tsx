import type { Profile, TimelineResponse, HistoryItem } from "../lib/api";

export function ScoreBadge({ score, severity }: { score: number | null; severity: string | null }) {
  return <div className={`score-badge ${(severity || "unknown").toLowerCase()}`}><strong>{score ?? "—"}</strong><span>{severity || "Unavailable"}</span></div>;
}

export function CvssSection({ profile }: { profile: Profile }) {
  return <ProfileSection id="cvss" title="Severity & CVSS" intro="CVSS describes technical severity. Multiple assessments may coexist and are shown with their source attribution.">
    {profile.cvss.length ? <div className="cvss-list">{profile.cvss.map((metric) => <article className="cvss-card" key={metric.id}><div className="cvss-card-head"><ScoreBadge score={metric.base_score} severity={metric.severity} /><div><strong>CVSS {metric.version}</strong><span className="source-label">Source {metric.source_id?.slice(0, 8) || "unavailable"}</span></div></div><dl className="metric-list"><div><dt>Vector</dt><dd>{metric.vector || "Unavailable"}</dd></div><div><dt>Exploitability</dt><dd>{metric.exploitability_score ?? "—"}</dd></div><div><dt>Impact</dt><dd>{metric.impact_score ?? "—"}</dd></div></dl></article>)}</div> : <Empty text="No CVSS assessment is available." />}
  </ProfileSection>;
}

export function IntelligenceSection({ profile }: { profile: Profile }) {
  const kev = profile.kev[0];
  return <ProfileSection id="exploitation" title="Exploitation intelligence" intro="KEV membership indicates inclusion in CISA's known exploited vulnerabilities catalog. EPSS is an estimated probability, not confirmation of exploitation.">
    <div className="intel-grid"><div className={`intel-card ${kev ? "alert-card" : ""}`}><span className="section-kicker">CISA KEV</span><strong>{kev ? "Known exploited" : "Not listed"}</strong>{kev ? <><small>Added {formatDate(kev.date_added)}</small><small>{kev.required_action || "Required action unavailable."}</small></> : <small>Absence from this catalog is not proof of no exploitation.</small>}</div><div className="intel-card"><span className="section-kicker">FIRST EPSS</span><strong>{profile.epss ? `${(profile.epss.score * 100).toFixed(1)}%` : "Unavailable"}</strong><small>{profile.epss?.percentile != null ? `Percentile ${(profile.epss.percentile * 100).toFixed(1)}%` : "No observation available."}</small></div></div>{kev && <dl className="detail-grid"><div><dt>Vendor / product</dt><dd>{kev.vendor_project || "Unavailable"} / {kev.product || "Unavailable"}</dd></div><div><dt>Due date</dt><dd>{formatDate(kev.due_date)}</dd></div><div><dt>Ransomware use</dt><dd>{kev.known_ransomware_campaign_use || "Unavailable"}</dd></div><div><dt>Catalog</dt><dd>{kev.catalog_version || "Unavailable"}</dd></div></dl>}
  </ProfileSection>;
}

export function ProductsSection({ profile }: { profile: Profile }) {
  return <ProfileSection id="products" title="Affected products" intro="Product coverage reflects reported source data. An unlisted product is not inferred to be unaffected.">
    {profile.affected_products.length ? <div className="table-wrap"><table><thead><tr><th>Vendor / product</th><th>Version</th><th>Range</th><th>Status</th></tr></thead><tbody>{profile.affected_products.map((item) => <tr key={item.id}><td>{item.vendor || "Unknown"} / {item.product}</td><td>{item.version || "—"}</td><td>{item.version_start || item.version_end ? `${item.version_start || "−∞"} to ${item.version_end || "∞"}` : "—"}</td><td><span className={item.status === "affected" ? "status-affected" : "status-muted"}>{item.status}</span></td></tr>)}</tbody></table></div> : <Empty text="No normalized affected-product data is available." />}
    {profile.applicability.length > 0 && <details className="applicability"><summary>View preserved CPE applicability matches ({profile.applicability.length})</summary><ul>{profile.applicability.map((item, index) => <li key={`${item.configuration_id}-${index}`}><strong>{item.vulnerable === false ? "Not vulnerable" : "Vulnerable match"}</strong><span>{item.cpe_name || item.criteria || "Criteria unavailable"}</span></li>)}</ul></details>}
  </ProfileSection>;
}

export function CweSection({ profile }: { profile: Profile }) {
  return <ProfileSection id="cwe" title="CWE classification" intro="Weakness classifications are source-reported and may include multiple values."><div className="cwe-grid">{profile.cwe.length ? profile.cwe.map((item) => <article className="cwe-card" key={item.id}><strong>{item.id}</strong><span>{item.name || "Name unavailable"}</span><p>{item.description || "Description unavailable."}</p></article>) : <Empty text="No CWE classification is available." />}</div></ProfileSection>;
}

export function EpssSection({ history }: { history: HistoryItem[] }) {
  return <ProfileSection id="epss-history" title="EPSS history" intro="Historical EPSS observations show estimated exploitation probability over time. They are not confirmed exploitation events.">{history.length ? <div className="history-list">{history.map((item, index) => <div key={`${String(item.id)}-${index}`}><strong>{typeof item.score === "number" ? `${(item.score * 100).toFixed(1)}%` : "Unavailable"}</strong><span>{String(item.score_at || item.observed_at || "Date unavailable")}</span></div>)}</div> : <Empty text="No EPSS history is available." />}</ProfileSection>;
}

export function TimelineSection({ timeline }: { timeline: TimelineResponse | null }) {
  return <ProfileSection id="timeline" title="Timeline" intro="Events are ordered by source event time and preserve observation time when available.">{timeline?.items.length ? <div className="timeline-list">{timeline.items.map((event) => <details key={event.id}><summary><span className="timeline-dot" />{event.event_type.replaceAll("_", " ")}<time>{formatDate(event.event_at)}</time></summary><div className="timeline-detail"><span>Source {event.source_id?.slice(0, 8) || "unavailable"}</span><span>Observed {formatDate(event.observed_at)}</span><pre>{event.payload ? JSON.stringify(event.payload, null, 2) : "No event detail available."}</pre></div></details>)}</div> : <Empty text="No timeline events are available." />}</ProfileSection>;
}

export function QualitySection({ profile }: { profile: Profile }) {
  return <ProfileSection id="quality" title="Data quality" intro="These measurements describe evidence completeness and consistency; they are not a factual certainty score."><div className="quality-metrics">{Object.entries(profile.quality.completeness).map(([key, value]) => <div key={key}><span>{key.replaceAll("_", " ")}</span><strong>{value == null ? "Unavailable" : `${Math.round(value * 100)}%`}</strong></div>)}</div>{profile.quality.findings.length ? <ul className="finding-list">{profile.quality.findings.map((finding) => <li key={`${finding.rule_id}-${finding.message}`}><b className={`finding-${finding.severity}`}>{finding.severity}</b><span><strong>{finding.rule_id}</strong>{finding.message}</span></li>)}</ul> : <p className="muted">No validation findings were reported.</p>}<p className="quality-note">Source coverage: {String(profile.quality.source_coverage.source_count ?? "Unavailable")} sources · Freshness: {String(profile.quality.freshness.latest_observation_at ?? "Unavailable")}</p></ProfileSection>;
}

export function SourcesSection({ profile }: { profile: Profile }) {
  return <ProfileSection id="sources" title="Sources & references" intro="Source labels identify where reported information came from. NexCVE does not apply a universal source ranking."><div className="source-chips">{profile.sources.length ? profile.sources.map((source) => <span key={source.id}>{source.name}</span>) : <span>Source information unavailable</span>}</div>{profile.references.length ? <ul className="reference-list">{profile.references.map((reference) => <li key={reference.url}><a href={reference.url} target="_blank" rel="noopener noreferrer">{reference.source_name || "External reference"}<span>↗</span></a><small>{reference.tags?.join(" · ") || "Tag unavailable"}</small></li>)}</ul> : <Empty text="No references are available." />}</ProfileSection>;
}

function ProfileSection({ id, title, intro, children }: { id: string; title: string; intro: string; children: React.ReactNode }) { return <section id={id} className="profile-section"><h2>{title}</h2><p className="section-intro">{intro}</p>{children}</section>; }
function Empty({ text }: { text: string }) { return <p className="empty-inline">{text}</p>; }
function formatDate(value: string | null | undefined) { return value ? new Intl.DateTimeFormat("en", { dateStyle: "medium" }).format(new Date(value)) : "Unavailable"; }
