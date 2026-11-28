"use client";

import Link from "next/link";
import { useState } from "react";

export function SiteHeader() {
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
        <Link href="/">Home</Link>
        <Link href="/search">Vulnerability search</Link>
        <span className="nav-muted">Analytics <small>soon</small></span>
        <a href="/docs">Documentation</a>
      </nav>
    </header>
  );
}
