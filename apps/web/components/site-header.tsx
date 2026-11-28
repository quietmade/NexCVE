"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";

const links = [
  { href: "/", label: "Home", match: (path: string) => path === "/" },
  { href: "/search", label: "Vulnerability search", match: (path: string) => path.startsWith("/search") || path.startsWith("/vulnerabilities") },
  { href: "/analytics", label: "Analytics", match: (path: string) => path.startsWith("/analytics") },
  { href: "/about", label: "Methodology", match: (path: string) => path.startsWith("/about") },
];

export function SiteHeader() {
  const pathname = usePathname();
  const [open, setOpen] = useState(false);

  return (
    <header className="site-header">
      <Link className="brand" href="/" aria-label="NexCVE home">
        <span className="brand-mark" aria-hidden="true">N</span>
        <span>
          NexCVE
          <small>Vulnerability intelligence</small>
        </span>
      </Link>
      <button
        className="menu-button"
        aria-expanded={open}
        aria-controls="site-nav"
        aria-label={open ? "Close navigation menu" : "Open navigation menu"}
        onClick={() => setOpen((value) => !value)}
      >
        {open ? "Close" : "Menu"}
      </button>
      <nav
        id="site-nav"
        className={open ? "site-nav open" : "site-nav"}
        aria-label="Primary"
        onKeyDown={(event) => {
          if (event.key === "Escape") setOpen(false);
        }}
      >
        {links.map((link) => {
          const active = link.match(pathname);
          return (
            <Link
              key={link.href}
              className={active ? "active" : ""}
              aria-current={active ? "page" : undefined}
              href={link.href}
              onClick={() => setOpen(false)}
            >
              {link.label}
            </Link>
          );
        })}
      </nav>
    </header>
  );
}

export function SiteFooter() {
  return (
    <footer className="site-footer">
      <span>© NexCVE · Open vulnerability intelligence, grounded in evidence.</span>
      <nav aria-label="Footer" style={{ display: "flex", gap: 20 }}>
        <Link href="/search">Search</Link>
        <Link href="/analytics">Analytics</Link>
        <Link href="/about">Methodology</Link>
      </nav>
    </footer>
  );
}
