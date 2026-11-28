import type { Metadata } from "next";

export async function generateMetadata({
  params,
}: {
  params: Promise<{ cve_id: string }>;
}): Promise<Metadata> {
  const { cve_id } = await params;
  const id = cve_id.toUpperCase();
  const url = `/vulnerabilities/${encodeURIComponent(id)}`;
  return {
    title: `${id} | NexCVE`,
    description: `Source-backed vulnerability intelligence profile for ${id}.`,
    alternates: { canonical: url },
    openGraph: {
      title: `${id} vulnerability profile | NexCVE`,
      description: `Source-backed vulnerability intelligence profile for ${id}.`,
      url,
      type: "article",
    },
  };
}

export default function VulnerabilityLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return children;
}
