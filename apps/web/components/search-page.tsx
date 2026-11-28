"use client";

import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { fetchVulnerabilities, type PageResponse } from "../lib/api";
import { SearchBar } from "./search-bar";
import { SearchResults } from "./search-results";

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
        setError(reason instanceof Error ? reason.message : "Unable to load results.");
        setLoadedParams(paramsString);
      })
    return () => controller.abort();
  }, [params, paramsString]);

  function update(changes: Record<string, string>) {
    const next = new URLSearchParams(params);
    Object.entries(changes).forEach(([key, value]) => value ? next.set(key, value) : next.delete(key));
    next.set("page", "1");
    router.push(`${pathname}?${next.toString()}`);
  }
  const page = Number(params.get("page") || "1");
  const pageSize = Number(params.get("page_size") || "25");
  const totalPages = data ? Math.ceil(data.total / pageSize) : 0;
  const loading = loadedParams !== paramsString;

  return (
    <main className="page-shell">
      <section className="page-heading">
        <p className="eyebrow">Discovery</p>
        <h1>Search vulnerability intelligence.</h1>
        <p>Explore source-backed CVE records and follow the evidence trail behind each result.</p>
      </section>
      <SearchBar initialValue={params.get("q") || params.get("cve_id") || ""} onSearch={(value) => update({ q: value, cve_id: "" })} />
      <section className="filter-panel" aria-label="Search filters">
        <label>Severity<select value={params.get("severity") || ""} onChange={(e) => update({ severity: e.target.value })}><option value="">All severities</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option></select></label>
        <label>KEV status<select value={params.get("kev") || ""} onChange={(e) => update({ kev: e.target.value })}><option value="">Any KEV status</option><option value="true">KEV listed</option><option value="false">Not KEV listed</option></select></label>
        <label>Sort<select value={params.get("sort") || "modified"} onChange={(e) => update({ sort: e.target.value })}><option value="modified">Recently modified</option><option value="published">Recently published</option><option value="score">Highest CVSS</option><option value="cve_id">CVE identifier</option></select></label>
        <button className="button button-quiet" onClick={() => router.push("/search")}>Clear filters</button>
      </section>
      <div className="results-heading"><span>{data ? `${data.total.toLocaleString()} results` : "Searching…"}</span><span className="result-query">{params.get("q") ? `for “${params.get("q")}”` : ""}</span></div>
      <SearchResults data={data} loading={loading} error={error} />
      {data && totalPages > 1 && <nav className="pagination" aria-label="Search results pages"><button className="button button-quiet" disabled={page <= 1} onClick={() => update({ page: String(page - 1) })}>Previous</button><span>Page {page} of {totalPages}</span><button className="button button-quiet" disabled={page >= totalPages} onClick={() => update({ page: String(page + 1) })}>Next</button></nav>}
    </main>
  );
}
