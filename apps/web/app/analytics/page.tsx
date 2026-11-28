import { Suspense } from "react";
import { SiteFooter, SiteHeader } from "../../components/site-header";
import { AnalyticsDashboard } from "../../components/analytics-dashboard";

export default function AnalyticsPage() {
  return <><SiteHeader /><Suspense fallback={<main className="analytics-page"><div className="state-card">Loading analytics…</div></main>}><AnalyticsDashboard /></Suspense><SiteFooter /></>;
}
