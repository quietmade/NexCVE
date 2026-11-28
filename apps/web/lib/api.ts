export type VulnerabilitySummary = {
  cve_id: string;
  description: string | null;
  published_at: string | null;
  modified_at: string | null;
};

export type PageResponse = {
  items: VulnerabilitySummary[];
  page: number;
  page_size: number;
  total: number;
};

export type Profile = {
  cve_id: string;
  description: string | null;
  published_at: string | null;
  modified_at: string | null;
  lifecycle_status: string | null;
  cvss: CvssMetric[];
  cwe: CweClassification[];
  affected_products: AffectedProduct[];
  applicability: Applicability[];
  kev: KevRecord[];
  epss: EpssObservation | null;
  references: ReferenceItem[];
  sources: { id: string; key: string; name: string }[];
  quality: QualitySummary;
};
export type CvssMetric = { id: string; version: string; vector: string | null; base_score: number | null; severity: string | null; exploitability_score?: number | null; impact_score?: number | null; published_at?: string | null; source_id?: string | null };
export type CweClassification = { id: string; name: string | null; language?: string | null; description: string | null; source_id?: string | null };
export type AffectedProduct = { id: string; vendor: string | null; product: string; ecosystem?: string | null; version: string | null; version_start: string | null; version_end: string | null; version_start_inclusive: boolean | null; version_end_inclusive: boolean | null; status: string };
export type Applicability = { configuration_id: string | null; criteria: string | null; cpe_name: string | null; vulnerable: boolean | null; tree: Record<string, unknown> };
export type KevRecord = { id: string; vulnerability_name: string | null; short_description: string | null; date_added: string | null; due_date: string | null; vendor_project: string | null; product: string | null; required_action: string | null; known_ransomware_campaign_use: string | null; catalog_version: string | null };
export type EpssObservation = { id: string; score: number; percentile: number | null; score_at: string | null; observed_at?: string | null };
export type ReferenceItem = { url: string; source_name: string | null; tags?: string[] | null };
export type QualitySummary = { findings: { rule_id: string; severity: string; entity: string; message: string }[]; completeness: Record<string, number | null>; source_coverage: Record<string, unknown>; agreement: Record<string, unknown>; freshness: Record<string, unknown> };
export type TimelineResponse = { items: { id: string; event_type: string; event_key: string | null; source_id: string | null; raw_observation_id: string | null; event_at: string | null; observed_at: string | null; payload: Record<string, unknown> | null }[]; total: number; page: number; page_size: number };
export type HistoryItem = Record<string, unknown>;

const API_BASE =
  process.env.NEXT_PUBLIC_NEXCVE_API_URL ?? "http://localhost:8000";

export async function fetchVulnerabilities(
  params: URLSearchParams,
  signal?: AbortSignal,
): Promise<PageResponse> {
  const query = new URLSearchParams(params);
  const response = await fetch(
    `${API_BASE}/v1/vulnerabilities?${query.toString()}`,
    { signal, headers: { Accept: "application/json" } },
  );
  if (!response.ok) {
    throw new Error(
      response.status === 429
        ? "The API is rate limited. Please try again shortly."
        : "Unable to load vulnerabilities.",
    );
  }
  return response.json() as Promise<PageResponse>;
}

export async function fetchJson<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    signal,
    headers: { Accept: "application/json" },
  });
  if (!response.ok) throw new Error(response.status === 404 ? "CVE not found." : "Unable to load vulnerability intelligence.");
  return response.json() as Promise<T>;
}

export async function fetchProfile(cveId: string, signal?: AbortSignal) {
  return fetchJson<Profile>(`/v1/vulnerabilities/${encodeURIComponent(cveId)}`, signal);
}

export type AnalyticsOverview = { total_indexed: number; critical: number; high: number; kev_listed: number; with_epss: number; published_with_dates: number; severity_methodology: string };
export type AnalyticsPoint = { period: string; count: number };
export type AnalyticsItem = { name: string; count: number };
export type EpssAnalytics = { observations: { date: string; average_score: number; count: number }[]; distribution: { bucket: string; count: number }[] };
