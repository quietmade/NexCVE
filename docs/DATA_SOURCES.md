# Data Sources

**Status:** MVP source policy  
**Purpose:** Define supported source roles, limitations, provenance, and legal review requirements.

## Source strategy
| Source | MVP purpose/access | Limitations and fallback |
|---|---|---|
| CVE Program CVE List V5 | Canonical CVE IDs, descriptions, references, publication/modified metadata; official distributed records. | Record revisions and rejected/reserved states. If unavailable, retain last successful observation and mark freshness stale; do not invent data. Terms and redistribution scope require confirmation. |
| NVD API 2.0 | CVSS, CWE, configurations, references, enrichment; API access. | Enrichment may lag or differ from vendors; rate limits/API availability apply. CVE List remains identity fallback. Cache only as terms permit. |
| CISA KEV catalog | Known-exploited membership, date added, due date, vendor/project, required action; catalog download/API if available. | Absence is not evidence of no exploitation. Preserve catalog version/date; if unavailable, retain prior status as stale. Attribution/redistribution terms require confirmation. |
| FIRST EPSS | Timestamped exploitation probability score; published API/data access. | Prediction is not exploitation evidence or severity. Preserve score timestamp/model semantics; do not fill missing scores with zero. Terms and redistribution require confirmation. |
| GitHub Security Advisories | Ecosystem advisories, affected ranges, fixes, references; API/export access subject to credentials and terms. | Coverage is ecosystem-specific; identity and licensing/quotas vary. Use as enrichment, not canonical CVE identity, after terms review. |
| Vendor advisories | Post-MVP enrichment for fixes, mitigations, impact, and disclosure context; vendor-specific pages/feeds. | Structure, history, access, and licensing vary; pages can disappear. Store permitted evidence/links and retain prior observations; never treat an unverified vendor claim as independently verified. |

## Concept distinctions
KEV membership means CISA lists the vulnerability as known exploited. EPSS is a model probability estimate. Published severity is a source-provided CVSS or equivalent assessment. Verified exploitation evidence is an explicitly sourced event/assertion. These values must remain separate in storage, API responses, and UI.
Every connector records source, original URL/reference, source publication/update date when supplied, retrieval date, source key, terms/redistribution classification, response status, checksum, parser/version, and permitted reproducible evidence. MVP connectors are CVE List V5, NVD, KEV, and EPSS; GitHub and vendor connectors require the stated terms review before activation. Connectors must be idempotent, retryable with bounded backoff, rate-limit aware, observable, schema-validating, and preserve source-specific values. Track failures, quarantine, checkpoints, and staleness. Never substitute retrieval for publication or invent missing dates.

## CVE List V5 implementation notes

The official CVE List V5 is maintained by the CVE Project at
[`CVEProject/cvelistV5`](https://github.com/CVEProject/cvelistV5). Its records
are CVE JSON 5 files under `cves/`, with releases containing full baselines
and deltas. The repository README states that records are updated regularly
from the official CVE Services API and may include CNA, CVE Program, and
optional ADP containers. The adapter therefore validates the common
`cveMetadata` envelope and preserves all containers rather than assuming a
single CNA container.

M4.2 parses supplied records and local checkouts; it does not silently invent a
remote endpoint, schedule, or download policy. A future acquisition job must
choose Git checkout or release archives explicitly, record the acquisition
metadata, and follow the CVE Program Terms of Use. Redistribution and raw
payload retention remain subject to legal review.

## Unresolved external decisions
Legal review must approve licensing, attribution, redistribution/caching, quote limits, API credentials/quotas, retention, and whether raw payloads may be stored for each source before production. Public accessibility does not imply unrestricted redistribution. Until approved, store only the minimum permitted metadata and original links, and do not publish copied source content.

M4.3 provides explicit local discovery and opt-in Git synchronization for the official CVE List V5 repository. It records the Git revision when available; non-Git local fixtures are labeled `local`. Remote synchronization is never implicit and automated tests use no live network.

M4.4 supports the official CISA KEV JSON catalog and FIRST EPSS CSV format. KEV membership means inclusion in CISA's catalog and absence from a snapshot is not evidence of non-exploitation. EPSS is FIRST's estimated probability of exploitation in the next 30 days, not confirmation. Source attribution, raw retention, redistribution, and licensing remain subject to each provider's terms and project legal review.

M4.5 adds NVD CVE API 2.0 enrichment from `https://services.nvd.nist.gov/rest/json/cves/2.0`. An optional `NVD_API_KEY` may be supplied through the environment for operational rate-limit access; it is never hard-coded or logged. NVD data is source-reported: CVSS is severity, CWE is classification, CPE configurations express applicability logic, and references are not independently verified by inclusion in NVD.
