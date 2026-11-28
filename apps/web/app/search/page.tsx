import type { Metadata } from "next";
import { Suspense } from "react";
import { SearchPage } from "../../components/search-page";
import { SiteFooter, SiteHeader } from "../../components/site-header";

export const metadata: Metadata = {
  title: "Vulnerability search",
  description:
    "Search source-backed CVE records by identifier, keyword, severity, and CISA KEV status, with preserved provenance and dates.",
  alternates: { canonical: "/search" },
  openGraph: {
    title: "Vulnerability search | NexCVE",
    description: "Search source-backed CVE records by identifier, keyword, severity, and CISA KEV status.",
    url: "/search",
  },
};

export default function SearchRoute() {
  return (
    <>
      <SiteHeader />
      <Suspense fallback={<main className="page-shell"><div className="state-card" aria-busy="true">Loading search…</div></main>}>
        <SearchPage />
      </Suspense>
      <SiteFooter />
    </>
  );
}
