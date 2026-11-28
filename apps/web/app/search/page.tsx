import { Suspense } from "react";
import { SearchPage } from "../../components/search-page";
import { SiteFooter, SiteHeader } from "../../components/site-header";

export default function SearchRoute() {
  return <><SiteHeader /><Suspense fallback={<main className="page-shell"><div className="state-card">Loading search…</div></main>}><SearchPage /></Suspense><SiteFooter /></>;
}
