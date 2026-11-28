"use client";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { fetchVulnerabilities, type PageResponse } from "../lib/api";
import { SearchBar } from "./search-bar";
import { SearchResults } from "./search-results";

type FilterKey = "q" | "cve_id" | "severity" | "kev";
const filterLabels: Record<FilterKey, string> = {
  q: "Query",
  cve_id: "CVE",
  severity: "Severity",
  kev: "KEV",
};

export function SearchPage() {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const [data, setData] = useState<PageResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loadedParams, setLoadedParams] = useState<string | null>(null);
  const paramsString = searchParams.toString();
  const params = useMemo(() => new URLSearchParams(paramsString), [paramsString]);

  useEffect(() => {
    const controller = new AbortController();
    fetchVulnerabilities(params, controller.signal)
      .then((value) => {
        setData(value);
        setError(null);
        setLoadedParams(paramsString);
      })
      .catch((reason: unknown) => {
        if (reason instanceof DOMException && reason.name === "AbortError") return;
        setData(null);
        setError(reason instanceof Error ? reason.message : "Unable to load results.");
        setLoadedParams(paramsString);
      });
    return () => controller.abort();
  }, [params, paramsString]);

  function update(changes: Record<string, string>) {
    const next = new URLSearchParams(params);
    Object.entries(changes).forEach(([key, value]) => {
      if (value) next.set(key, value);
      else next.delete(key);
    });
    if (!("page" in changes)) next.set("page", "1");
    router.push(`${pathname}?${next.toString()}`);
  }

  const page = Number(params.get("page") || "1");
  const pageSize = Number(params.get("page_size") || "25");
  const totalPages = data ? Math.max(1, Math.ceil(data.total / pageSize)) : 0;
  const loading = loadedParams !== paramsString;
  const activeFilters = (["q", "cve_id", "severity", "kev"] as FilterKey[])
    .map((key) => ({ key, value: params.get(key) || "" }))
    .filter((filter) => filter.value);
  const resultLabel = data
    ? `${data.total.toLocaleString()} ${data.total === 1 ? "record" : "records"}`
    : "Searching…";

  return (
    <main className="page-shell">
      <section className="page-heading">
        <p className="eyebrow">Discovery</p>
        <h1>Search vulnerability intelligence.</h1>
        <p>
          Explore source-backed CVE records and follow the evidence trail behind each result.
          Filters run against the indexed dataset, not the whole public corpus.
        </p>
      </section>

      <SearchBar
        key={params.get("q") || params.get("cve_id") || "search"}
        initialValue={params.get("q") || params.get("cve_id") || ""}
        onSearch={(value) => update({ q: value, cve_id: "" })}
      />

      <div className="search-layout">
        <aside className="filter-panel" aria-label="Search filters">
          <h2>Refine results</h2>
          <label>
            Severity
            <select value={params.get("severity") || ""} onChange={(event) => update({ severity: event.target.value })}>
              <option value="">All severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
          </label>
          <label>
            KEV status
            <select value={params.get("kev") || ""} onChange={(event) => update({ kev: event.target.value })}>
              <option value="">Any KEV status</option>
              <option value="true">KEV listed</option>
              <option value="false">Not KEV listed</option>
            </select>
          </label>
          <label>
            Sort by
            <select value={params.get("sort") || "modified"} onChange={(event) => update({ sort: event.target.value })}>
              <option value="modified">Recently modified</option>
              <option value="published">Recently published</option>
              <option value="score">Highest CVSS</option>
              <option value="cve_id">CVE identifier</option>
            </select>
          </label>
          <div className="filter-actions">
            <button className="button button-quiet" onClick={() => router.push(pathname)} disabled={!activeFilters.length}>
              Reset filters
            </button>
            {params.get("sort") && params.get("sort") !== "modified" && (
              <button className="button button-quiet" onClick={() => update({ sort: "" })}>Default sort</button>
            )}
          </div>
          <p className="filter-note">
            Severity reflects the highest available CVSS assessment per CVE. KEV membership and
            EPSS probability are separate dimensions.
          </p>
        </aside>

        <section aria-label="Search results">
          {activeFilters.length > 0 && (
            <div className="active-filters">
              <span className="label">Active</span>
              {activeFilters.map((filter) => (
                <span className="chip" key={filter.key}>
                  {filterLabels[filter.key]}: {filter.key === "kev" ? (filter.value === "true" ? "listed" : "not listed") : filter.value}
                  <button
                    type="button"
                    aria-label={`Remove ${filterLabels[filter.key]} filter`}
                    onClick={() => update({ [filter.key]: "" })}
                  >
                    ✕
                  </button>
                </span>
              ))}
            </div>
          )}

          <div className="results-heading" aria-live="polite">
            <span>{resultLabel}</span>
            {params.get("q") && <span className="result-query">for “{params.get("q")}”</span>}
            {params.get("cve_id") && <span className="result-query">matching {params.get("cve_id")}</span>}
          </div>

          <SearchResults data={data} loading={loading} error={error} />

          {data && totalPages > 1 && (
            <nav className="pagination" aria-label="Search results pages">
              <button className="button button-quiet" disabled={page <= 1 || loading} onClick={() => update({ page: String(page - 1) })}>
                ← Previous
              </button>
              <span>Page {page} of {totalPages}</span>
              <button className="button button-quiet" disabled={page >= totalPages || loading} onClick={() => update({ page: String(page + 1) })}>
                Next →
              </button>
            </nav>
          )}

          {data && data.items.length > 0 && (
            <p className="filter-note" style={{ marginTop: 24 }}>
              Looking for aggregate context? <Link className="text-link" href="/analytics">Open the analytics dashboard →</Link>
            </p>
          )}
        </section>
      </div>
    </main>
  );
}
