import type { Metadata } from "next";
import { absoluteUrl } from "../../../lib/site";

export async function generateMetadata({
  params,
}: {
  params: Promise<{ cve_id: string }>;
}): Promise<Metadata> {
  const { cve_id } = await params;
  const id = cve_id.toUpperCase();
  const url = `/vulnerabilities/${encodeURIComponent(id)}`;
  const description = `Source-backed vulnerability intelligence profile for ${id}, including CVSS assessments, CISA KEV status, EPSS observations, affected products, and preserved provenance.`;
  return {
    title: `${id} vulnerability profile`,
    description,
    alternates: { canonical: url },
    openGraph: {
      title: `${id} vulnerability profile | NexCVE`,
      description,
      url: absoluteUrl(url),
      type: "article",
      siteName: "NexCVE",
    },
    twitter: {
      card: "summary",
      title: `${id} vulnerability profile | NexCVE`,
      description,
    },
    robots: { index: true, follow: true },
  };
}

export default function VulnerabilityLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return children;
}
