import type { ReactNode } from "react";

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;

export function SeverityBadge({ severity }: { severity: string | null | undefined }) {
  const value = severity?.toUpperCase();
  if (!value || !SEVERITIES.includes(value as (typeof SEVERITIES)[number])) {
    return <span className="badge badge-unavailable">Unrated</span>;
  }
  return <span className={`badge badge-${value.toLowerCase()}`}>{value}</span>;
}

export function KevBadge({ listed }: { listed: boolean }) {
  return listed
    ? <span className="badge badge-kev">CISA KEV</span>
    : <span className="badge">Not in KEV</span>;
}

export function StatCard({ label, value, note }: { label: string; value: string; note?: string }) {
  return (
    <div className="stat-card">
      <span>{label}</span>
      <strong>{value}</strong>
      {note && <small>{note}</small>}
    </div>
  );
}

export function SectionHeading({ eyebrow, title, action }: { eyebrow?: string; title: string; action?: ReactNode }) {
  return (
    <div className="section-heading">
      <div>
        {eyebrow && <p className="eyebrow">{eyebrow}</p>}
        <h2>{title}</h2>
      </div>
      {action}
    </div>
  );
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="state-card">
      <strong>{title}</strong>
      {children && <span>{children}</span>}
    </div>
  );
}

export function ErrorState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="state-card error-state" role="alert">
      <strong>{title}</strong>
      {children && <span>{children}</span>}
    </div>
  );
}
