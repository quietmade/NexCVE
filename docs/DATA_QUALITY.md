# Data Quality

**Status:** Planned MVP requirements  
**Purpose:** Make correctness and freshness measurable rather than implicit.

## Quality dimensions

| Dimension | MVP expectation |
|---|---|
| Identity | One canonical normalized vulnerability per canonical CVE ID |
| Completeness | Missing source fields remain explicitly unknown |
| Provenance | Published fields and relationships trace to assertions |
| Consistency | Source-specific values are preserved; conflicts are visible |
| Freshness | Successful retrieval and age are visible per source/record |
| Timeliness | Scheduled runs reach success or observable terminal failure |
| Reproducibility | A revision records its assertion and parser inputs |
| Integrity | Foreign keys, uniqueness, checksums, and transactional projections hold |

## Required checks

Validate identifiers, dates and precision, enumerations, version ranges,
foreign keys, source keys, checksums, duplicate canonical IDs, and relationship
cardinality. Test unchanged replay, changed input, correction, retraction,
conflict, missing record, and parser-version behavior.

## Publication rule

Invalid or unsupported data is quarantined. Uncertainty is represented as
status or unknown, not filled by inference. KEV absence does not prove lack of
exploitation; EPSS does not prove exploitation; severity does not prove
exploitability.

Threat-intelligence quality checks keep KEV membership, EPSS probability, and CVSS severity independent. KEV identifiers and dates are validated; EPSS scores and percentiles must be within 0..1; source snapshots, observation dates, and raw payloads remain traceable.

NVD validation requires CVE identifiers and timestamps to be valid, CVSS base scores to be within 0..10, and source payloads to remain available. Unsupported or incomplete applicability data is retained in the original configuration tree rather than silently discarded.
