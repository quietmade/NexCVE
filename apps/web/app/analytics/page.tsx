import type { Metadata } from "next";
import { Suspense } from "react";
import { SiteFooter, SiteHeader } from "../../components/site-header";
import { AnalyticsDashboard } from "../../components/analytics-dashboard";

export const metadata: Metadata = {
  title: "Vulnerability analytics",
  description:
    "Explore severity distribution, publication and modification trends, KEV coverage, EPSS distribution, and CWE, vendor, and product rankings from the indexed NexCVE dataset.",
  alternates: { canonical: "/analytics" },
  openGraph: {
    title: "Vulnerability analytics | NexCVE",
    description: "Severity, exploitation signals, trends, and rankings from the indexed NexCVE dataset.",
    url: "/analytics",
  },
};

export default function AnalyticsPage() {
  return (
    <>
      <SiteHeader />
      <Suspense fallback={<main className="analytics-page"><div className="state-card" aria-busy="true">Loading analytics…</div></main>}>
        <AnalyticsDashboard />
      </Suspense>
      <SiteFooter />
    </>
  );
}
