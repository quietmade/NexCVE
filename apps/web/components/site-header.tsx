"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";

export function SiteHeader() {
  const pathname = usePathname();
  const [open, setOpen] = useState(false);
  return (
    <header className="site-header">
      <Link className="brand" href="/" aria-label="NexCVE home">
        <span className="brand-mark">N</span>
        <span>NexCVE</span>
      </Link>
      <button
        className="menu-button"
        aria-expanded={open}
        aria-controls="site-nav"
        onClick={() => setOpen((value) => !value)}
      >
        Menu
      </button>
      <nav id="site-nav" className={open ? "site-nav open" : "site-nav"}>
        <Link className={pathname === "/" ? "active" : ""} aria-current={pathname === "/" ? "page" : undefined} href="/" onClick={() => setOpen(false)}>Home</Link>
        <Link className={pathname.startsWith("/search") ? "active" : ""} aria-current={pathname.startsWith("/search") ? "page" : undefined} href="/search" onClick={() => setOpen(false)}>Vulnerability search</Link>
        <Link className={pathname.startsWith("/analytics") ? "active" : ""} aria-current={pathname.startsWith("/analytics") ? "page" : undefined} href="/analytics" onClick={() => setOpen(false)}>Analytics</Link>
        <Link href="/about" onClick={() => setOpen(false)}>Methodology</Link>
      </nav>
    </header>
  );
}

export function SiteFooter() {
  return <footer className="site-footer"><span>© NexCVE</span><span>Open vulnerability intelligence, grounded in evidence.</span><Link href="/about">Methodology</Link></footer>;
}
