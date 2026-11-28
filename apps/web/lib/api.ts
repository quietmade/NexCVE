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
