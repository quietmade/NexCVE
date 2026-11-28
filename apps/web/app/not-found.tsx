import Link from "next/link";
import { SiteFooter, SiteHeader } from "../components/site-header";

export default function NotFound() {
  return <><SiteHeader /><main className="not-found"><p className="eyebrow">404 / Not found</p><h1>This record is not here.</h1><p>Try searching the indexed vulnerability records or return to the NexCVE home page.</p><div><Link className="button button-primary" href="/search">Search vulnerabilities</Link><Link className="button button-quiet" href="/">Go home</Link></div></main><SiteFooter /></>;
}
