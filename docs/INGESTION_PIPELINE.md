# Ingestion Pipeline

**Status:** Implemented M4.2 foundation  
**Purpose:** Define how untrusted source data becomes traceable normalized data.

## Pipeline

1. Scheduler selects an enabled source connector.
2. Connector fetches only an approved source endpoint using timeouts, size
   limits, rate limits, and SSRF-safe host/address checks.
3. The run records source, start/end status, response metadata, checksum,
   parser version, and retrieval timestamp.
4. The raw observation is retained or referenced according to source terms.
5. Schema validation accepts valid records and quarantines invalid records.
6. Normalization creates or updates canonical entities and field/relationship
   assertions without discarding source-specific values.
7. Assertion changes create assertion versions and a normalized revision.
8. Read projections are updated transactionally.
9. Freshness, metrics, and failure state are published.

## Implemented components

- `SourceAdapter`-compatible CVE List V5 adapter.
- One-record-at-a-time parsing from supplied records or a local
  `cvelistV5` checkout.
- `IngestionEngine` run lifecycle with `PENDING`, `RUNNING`, `COMPLETED`,
  `PARTIAL`, and `FAILED` states.
- SHA-256 content checksums and source-record-key deduplication.
- Raw observations, assertion records, assertion versions, and normalized
  revisions for accepted records.
- Quarantine records for malformed or semantically invalid records.
- Bounded transient retry helper with exponential backoff.

The engine is an internal library foundation. No public ingestion endpoint or
background queue was added in this milestone.

## CVE List V5 adapter

The adapter accepts CVE JSON 5 objects or bytes and validates
`cveMetadata.cveId`, `cveMetadata.state`, and supported ISO-8601 timestamps.
It preserves the complete decoded payload, source record key, source reference,
publication/update timestamps, and a deterministic checksum. Directory
processing uses `cves/*/*/*.json` and yields one record at a time.

The adapter does not assume a remote API endpoint. Acquisition of a checkout or
release archive remains an operational concern and must follow the CVE
Program's terms and source policy.

## Reliability rules

Runs are idempotent, retryable with bounded backoff, checkpointed where the
source supports it, and safe to replay. Duplicate checks use source-scoped keys
and content checksums. Failures are classified, observable, and recoverable;
they do not overwrite the last known valid published state.

An unchanged source key/checksum increments `unchanged_count` without adding a
raw observation. A changed checksum creates a new raw observation, assertion,
and normalized revision. Run counters record processed, accepted, rejected,
and unchanged records.

## Quarantine

Malformed, oversized, semantically invalid, or policy-blocked input is isolated
with source, run, record key, error class, and remediation action. Quarantined
input cannot update public projections.

Quarantine records retain the safe decoded payload when available, source/run
references, parser version, reason, error class, checksum when available, and
timestamp. Invalid JSON is quarantined without attempting to execute or
interpret its contents.

## Security

External content is untrusted. Fetchers must validate schemes and hosts,
reject private/reserved destinations, cap response sizes, constrain redirects,
sanitize any rendered markup, and never execute source content.

## M4.3 acquisition and checkpointing

`CveListAcquirer` accepts an existing checkout containing `cves/`; local discovery is the default. Remote Git synchronization is opt-in, bounded, and uses the official repository URL by default. It refuses non-Git directories and never executes repository content.

`source_sync_checkpoints` stores acquired and processed revisions separately. `processed_revision` advances only after a complete ingestion transaction commits; partial or failed processing leaves it unchanged. Missing records are retained and are not interpreted as withdrawals. Accepted records emit provenance-linked assertions for lifecycle metadata, assigning CNA, state, all descriptions, and all references across CNA, CVE Program, and ADP containers.

## M4.4 threat-intelligence enrichment

The internal `ThreatIntelEngine` reuses raw observations, checksums, quarantine, runs, and checkpoints for CISA KEV and FIRST EPSS. KEV entries are source-reported catalog membership and are not CVSS severity or independent exploitation verification. EPSS entries are dated 0–1 probabilities and are not proof of exploitation. Typed rows retain their raw-observation links; unchanged source key/checksum pairs are skipped and changed observations remain historical.

## M4.5 NVD enrichment

NVD API 2.0 is represented by `NvdAdapter`, `NvdApiClient`, and `NvdEngine`. The client uses bounded offset pagination (`startIndex`/`resultsPerPage`), optional `NVD_API_KEY`, configurable base URL and timeout, and bounded backoff for 429/5xx/network failures. It is caller-controlled and never runs at application startup. NVD records preserve raw JSON, source timestamps, CVSS assessments, CWE values, references, and the complete nested configuration tree. Source checkpoints advance only after a complete run.

### CWE classification identity

A persisted CWE classification is identified by
`(vulnerability_id, cwe_id, source_id, raw_observation_id)`, enforced by the
`uq_vulnerability_cwe_source_observation` constraint. NVD payloads can report
the same `CWE-*` value in more than one weakness entry, repeat it inside a
single description list, or attach language variants of the same value.

`NvdEngine` therefore collapses CWE descriptions per observation before
inserting rows:

- One row is written per `cwe_id` for the observation, so repeated values and
  language variants cannot create duplicate identities.
- Distinct `cwe_id` values are always preserved.
- When a value appears in multiple languages, the English description is
  preferred when present; otherwise the first occurrence in payload order is
  kept. The schema stores one language per identity, so other variants are not
  silently lost as evidence: the complete raw observation payload retains every
  weakness entry and description.
- Malformed weakness entries or descriptions, and non-`CWE-` values such as
  `NVD-CWE-noinfo`, are skipped rather than failing the run.

Because `raw_observation_id` is part of the identity, a changed NVD payload
creates a new observation and new historical classification rows instead of
overwriting earlier evidence. Replaying an unchanged payload is skipped by the
content checksum (`unchanged_count`) and inserts nothing. Duplicate-identity
failures are fixed by deduplicating before insert; database integrity errors
are not suppressed.
