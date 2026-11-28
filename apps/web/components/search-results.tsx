import Link from "next/link";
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
    return (
      <div className="results-grid" aria-live="polite" aria-busy="true">
        {[1, 2, 3, 4].map((item) => <div className="skeleton-card" key={item} />)}
      </div>
    );
  }
  if (error) {
    return (
      <div className="state-card error-state" role="alert">
        <strong>Could not load results</strong>
        <span>{error}</span>
        <span>The results list is not empty — the request failed. Check that the API is available and try again.</span>
      </div>
    );
  }
  if (!data || data.items.length === 0) {
    return (
      <div className="state-card">
        <strong>No vulnerabilities found</strong>
        <span>Try a different CVE identifier, keyword, or filter combination.</span>
        <span>
          You can also <Link className="text-link" href="/search">reset all filters</Link> or browse the{" "}
          <Link className="text-link" href="/analytics">analytics dashboard</Link>.
        </span>
      </div>
    );
  }
  return (
    <div className="results-grid">
      {data.items.map((item) => <VulnerabilityCard key={item.cve_id} item={item} />)}
    </div>
  );
}
