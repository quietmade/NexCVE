/**
 * Public site origin.
 *
 * The repository does not define a production domain, so deployment must set
 * NEXT_PUBLIC_SITE_URL. The fallback keeps local builds and metadata valid.
 */
export const SITE_URL = (process.env.NEXT_PUBLIC_NEXCVE_SITE_URL ?? "http://localhost:3000").replace(/\/$/, "");
export const SITE_NAME = "NexCVE";
export const SITE_DESCRIPTION =
  "Source-backed vulnerability intelligence with preserved provenance, historical observations, and traceable CVE records.";

export function absoluteUrl(path: string) {
  return `${SITE_URL}${path.startsWith("/") ? path : `/${path}`}`;
}
