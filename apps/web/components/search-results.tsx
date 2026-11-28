import type { PageResponse } from "../lib/api";
import { VulnerabilityCard } from "./vulnerability-card";

export function SearchResults({
  data,
  loading,
  error,
}: {
  data: PageResponse | null;
  loading: boolean;
  error: string | null;
}) {
  if (loading) {
    return <div className="results-grid" aria-live="polite" aria-busy="true">
      {[1, 2, 3].map((item) => <div className="skeleton-card" key={item} />)}
    </div>;
  }
  if (error) return <div className="state-card error-state" role="alert"><strong>Could not load results</strong><span>{error}</span></div>;
  if (!data || data.items.length === 0) {
    return <div className="state-card"><strong>No vulnerabilities found</strong><span>Try a different CVE, keyword, or filter.</span></div>;
  }
  return <div className="results-grid">{data.items.map((item) => <VulnerabilityCard key={item.cve_id} item={item} />)}</div>;
}
