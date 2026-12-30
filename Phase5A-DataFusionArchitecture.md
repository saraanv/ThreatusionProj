# Phase 5A — Data Fusion Engine architecture and scientific design

## Phase 5B.1 review amendment

This amendment supersedes conflicting proposals below. Approval covers the two persistence mappings and offline tests only. The future pilot requires valid CVSS and EPSS with experimental relative weights 35 and 40, no zero imputation and a separate verified KEV positive override. The CVSS preference 4.0, 3.1, 3.0, 2.0 remains experimental. Preserve selected version, contributor, original value, vector, path and evidence ID. Rescaling cannot harmonize versions. Quality is a structured vector per section 7 with a summary label, independent of priority.

Only observed snapshots and approximate retrieval reconstructions are creation modes. The former freezes visible evidence at capture. The latter uses retrieval as an imperfect knowledge proxy. Stored result retrieval reads a saved decision. Deterministic recalculation separately requires archived policy, engine and parser artifacts, frozen inputs and a matching recomputed canonical result hash. Retrieval alone proves no such match.

Fingerprint identifies canonical assessment inputs including cutoff, mode, policy and engine. Different implicit current cutoffs can yield different fingerprints. ResultHash verifies canonical decision output. Neither provides client retry protection. Proposed optional retry keys use 1–128 case-sensitive ASCII letters, digits, underscores or hyphens, unique per authenticated tenant, caller and create operation for 24 hours after acceptance. Atomically bind a key to canonical request bytes and digest including CVE, mode, supplied cutoff and policy with explicit omission markers before resolving defaults. Reauthorize retries, return the original assessment for equal requests, and reject different reuse with 409. Concurrent matching requests must share one completion. After expiry treat reuse as new. Stable caller identity and retention require approval. Multiple keys may resolve to one fingerprint, including an already saved row. One key column cannot represent these bindings or expire them independently under append-only rules. Defer key storage and HTTP handling. No third table is approved.

Use bounded strings per the 5B.1 specification. Future application writers should expose insert and read only, freeze the complete graph in one save, reject tracked modifications, deletions and later child additions, and append corrections as new assessments. Exclude bulk mutation paths. Restrictive FKs alone cannot enforce this. Database privileges are a separate future review requiring a dedicated role and ownership assessment. Assume no safe permission change on the shared Supabase role.

## 1. Executive summary

ThreatFusion should answer a bounded question. Given the evidence retained for one CVE by time T, which vulnerabilities deserve review first, and why? Without asset exposure, business impact or local controls, this is a global remediation priority, not expected organizational loss.

Recommend a pure, versioned decision function in ThreatusionProj.Application, a dedicated local evidence reader and two append-only tables. Start with a confirmed-exploitation queue followed by a continuous severity and likelihood ranking. Publish evidence quality independently. Keep the weighted KEV model as an experiment. A rule can place a CVE in urgent review even when no defensible numeric score exists.

The central limitation is historical visibility. Existing records support retrieval-bounded reconstruction. They cannot prove transaction visibility, normalization readiness or complete catalog coverage at an arbitrary past instant. Freeze every decision input at creation, distinguish reconstruction from replay, and collect prospective snapshots for evaluation. All designs from section 3 onward are proposals pending approval.

## 2. Actual codebase analysis

Paths are relative to the repository root. Entity names below correspond to `Entities/<name>.cs`. Mapping starts in `Data/ThreatFusionDbContext.cs` and includes individual files under `Data/Configurations/<name>Configuration.cs` for the normalized and EPSS entities.

### Identity, evidence and mutable state

| Existing type | Observed behavior and implication |
|---|---|
| Vulnerability | Inherits BaseEntity with integer Id, RegDate, RegTime, IsDeleted and DeletedAt. Unique CveId, Published, Status, Description, CvssScore, CvssSeverity and ReferenceCount form a current projection. No versioned metric selection here. |
| CisaKevEntry | Current CVE entry with optional VulnerabilityId, vendor, product, DateAdded, DueDate, action, ransomware information, CWEs, CatalogVersion and RetrievedAtUtc. Updated in place. A current catalog version cannot date an old evidence row. |
| ThreatSource | Integer identity, unique Code, Name, BaseUrl, IsEnabled and CreatedAtUtc. Infrastructure/Repositories/ThreatSourceRepository.cs implements tracked SingleOrDefaultAsync by code and Add. Lookup has no enabled predicate or state history. |
| SourceRecord | Long Id, required ThreatSourceId, nullable integer VulnerabilityId, ExternalRecordId, RetrievedAtUtc, PayloadJson stored as text and PayloadHash as char(64). Restricted relationships and unique (ThreatSourceId, ExternalRecordId, PayloadHash). Repeated identical imports do not form a complete observation log. Correlation may change the FK. |
| IngestionRun | Provider, start/completion, status, counts including evidence and matches, sanitized failure. SourceRecord has no run FK. A successful run or nearby timestamp cannot certify completeness or identify a record's commit. |
| VulnerabilityEpssScore | One row per SourceRecordId via a unique index, CveId, ScoreDate and required EpssScore and Percentile at precision (12,10). Index on (CveId, ScoreDate) permits multiple observations per day. Separate from generic normalization. |

### Normalized evidence inventory

| Entity or chain | Meaning for fusion |
|---|---|
| VulnerabilitySnapshotMetadata | LastModifiedUtc for one source snapshot. Missing metadata limits chronology. |
| VulnerabilityCvssMetric | Contributor, MetricType, Version, VectorString, BaseScore (4,2), BaseSeverity, subscores and version-specific attributes. Unique (SourceRecordId, EvidencePath). Retain alternatives and select one base score. |
| VulnerabilityWeakness, VulnerabilityCveTag | Original weakness text, CWE, language/type and contributor tags provide context. Counts should carry no risk weight. |
| VulnerabilityReference → VulnerabilityReferenceTag | URL, digest, contributor and child tags. Follow ReferenceId to the record. A link does not confirm exploitation. |
| VulnerabilityAffectedProduct → VulnerabilityAffectedVersion → VulnerabilityAffectedVersionChange | Product, package, status, version bounds and status transitions through AffectedProductId and AffectedVersionId. No local asset inventory. |
| VulnerabilityConfiguration → VulnerabilityConfigurationNode → VulnerabilityCpeMatch | Operators, negation, ParentNodeId, matching criteria, vulnerability flags, parsed CPE components and version bounds. Flattening loses applicability logic. |
| VulnerabilitySsvcAssessment | Contributor, role, version, AssessedAtUtc, exploitation, automation and technical impact. Keep contextual until overlap with KEV is evaluated. |

`Application/Normalization/NormalizationService.cs` and `Infrastructure/Normalization/NormalizationRepository.cs` separate parsing from persistence. The repository checks stored identity, compares existing rows, distinguishes AlreadyNormalized from Conflict and uses an explicit transaction for insertion. See also NvdNormalizationParser.cs, SnapshotReader.cs and CisaKevNormalizationParser.cs in that infrastructure directory. The CISA parser extracts products and weaknesses. It does not create a historical KEV membership signal. Backfill can create normalized rows later. Counts alone cannot prove faithful extraction.

### Read paths and provenance

- `Infrastructure/Repositories/NormalizedEvidenceSelection.cs` matches external ID **or** linked CVE, supports source and exact record filters, and otherwise selects latest per source by RetrievedAtUtc then Id descending when LatestOnly is set. KnownAsync also considers Vulnerability and CisaKevEntry. This can admit a conflicting link. `NormalizedIntelligenceRepository.cs` projects snapshot details. Under `Application/DTOs/Normalized/`, ProvenanceDto carries SourceRecordId, SourceCode, SourceName, ExternalRecordId and RetrievedAtUtc. SnapshotDto adds PayloadHash, optional metadata, IsLatestForSource, Counts and HasNormalizedRows.
- `Infrastructure/Repositories/EpssReadRepository.cs` uses AsNoTracking, EPSS code and score/external CVE equality. NewestFirst orders ScoreDate, retrieval and SourceRecordId descending. History supports LatestPerDate. IsLatestObservation compares against global observations even inside filtered history. Evidence includes the hash. Reuse ordering inside a cutoff, never the global flag.
- `Application/Features/Intelligence/Queries/GetVulnerabilityIntelligenceQueryHandler.cs` combines IVulnerabilityRepository, ICisaKevRepository, ISourceRecordRepository and IEpssReadRepository into `Application/DTOs/Intelligence/VulnerabilityIntelligenceDto.cs`. Returns null for absent NVD, absent KEV and zero evidence. It exposes EPSS provenance and count alongside current summaries and latest evidence retrieval. These sequential reads provide neither one historical snapshot nor per-field NVD/KEV lineage.

### Writes, visibility and conventions

- `Application/Services/CisaKevImportService.cs` imports a limited selection, looks up vulnerability IDs, applies current fields and links unmatched evidence. `NvdImportService.cs` and `NvdSinglePageImportService.cs` reconcile unmatched KEV entries and evidence and invoke `Infrastructure/Repositories/SourceRecordRepository.cs` StageEpssLinksAsync. That method protects existing conflicting links and excludes deleted targets. The NVD and CISA services hash UTF-8 raw content with SHA-256.
- `Infrastructure/Repositories/EpssRepository.cs` checks source enablement, looks for a live target, uses scoped saves and targeted unique retries. The graph and counters share a save. `Application/Services/IngestionRunTracker.cs` handles separate run writes. `Infrastructure/Repositories/UnitOfWork.cs` delegates SaveChangesAsync to EF. It does not wrap preceding reads. Phase4D.md documents races where both imports miss uncommitted matching data. Correlation cannot be a prerequisite.
- No global deletion filter was evident in ThreatFusionDbContext. `Infrastructure/Repositories/VulnerabilityRepository.cs` reads by CVE without a deletion predicate. EPSS linking requires both !IsDeleted and DeletedAt == null. Apply explicit fusion visibility rules.
- `Application/DependencyInjection.cs` scans the assembly for MediatR and registers scoped services. `Infrastructure/DependencyInjection.cs` binds scoped repositories, singleton parsers and HTTP clients. `Data/DependencyInjection.cs` registers ThreatFusionDbContext. Keep this single-project structure.
- `Application/Common/Validation/CveIdValidator.cs` accepts uppercase CVE, four year digits and at least four sequence digits within 50 characters. `Controllers/EpssReadController.cs` uses EpssObservation.ValidCve, direct BadRequest error objects and NotFound. `WebApi/ApiExceptionHandler.cs` maps ArgumentException to 400, HTTP failures to 502, timeout to 504, database failures to 503, cancellation to 499 and other failures to 500 using sanitized ProblemDetails. Its timeout title is import-specific.

Review anchors include Phase3D.md, Phase4A.md and Phase4D.md. Under `tests/ThreatusionProj.Tests/`, NormalizedReadTests.cs covers identity, history, ownership and translation. EpssReadTests.cs covers ties, unlinked evidence, hash and paging. UnifiedIntelligenceTests.cs covers provider combinations, mismatches, corrections, zero, deleted targets and replay. PostgresNormalizationTests.cs is an integration-test reference. The supplied baseline of 156 passing, two skipped, zero failures, 28 operations, 12 manual groups and a clean Release build was not rerun. Selected manual successes do not establish PostgreSQL rollback or concurrency safety.

## 3. Proposed architecture

### Component boundaries

```mermaid
flowchart LR
  API[FusionController] --> H[MediatR handlers]
  H --> O[FusionAssessmentService]
  H --> R[IFusionAssessmentRepository]
  O --> E[IFusionEvidenceReader]
  E --> DB[(PostgreSQL)]
  O --> P[Immutable policy registry]
  O --> D[Pure decision function]
  O --> R
  R --> DB
  D --> S[Selection and temporal checks]
  S --> F[Extraction and normalization]
  F --> C[Conflict resolution and availability]
  C --> A[Priority and quality]
  A --> X[Explanation and manifest]
```

The service captures the clock once, resolves an exact policy, controls the read snapshot, passes detached values to the core and optionally appends the result. The reader performs bounded CVE queries, projects raw bytes or original strings and typed rows, and reports which data it could read. Use sequential queries on one context. No provider calls, lazy loading, automatic normalization or ingestion side effects.

Proposed `Application/Fusion/` contains immutable input/output records and explicit functions. EvidenceSelector orders candidates. Provider extractors validate original fields and identify paths. SignalNormalizer converts units. AvailabilityAssessor distinguishes source presence from usable inputs. ConflictResolver adjudicates alternatives. Temporal rules compute ages at T. PriorityScorer and EvidenceQualityAssessor consume the same resolved set independently. ExplanationBuilder renders recorded decisions without recalculating them. Inject only deterministic policy and values into this core. No clock, EF, HTTP, culture-dependent comparisons or random IDs inside it.

### Data flow

```mermaid
flowchart TD
  T[CVE + cutoff + policy] --> B[Read consistent local snapshot]
  B --> M[Bounded evidence manifest]
  M --> V[Verify identity hash and effective time]
  V --> N[NVD metric alternatives]
  V --> K[KEV positive observations]
  V --> E[EPSS daily observations]
  N --> F[Resolve features and exclusions]
  K --> F
  E --> F
  F --> Q[Coverage and review flags]
  F --> P[Eligibility tier and score]
  Q --> X[Trace and canonical inputs]
  P --> X
  X --> Y[Preview]
  X --> W[Atomic append or existing result]
  W --> Z[Stored detail and replay]
```

## 4. Evidence selection and temporal semantics

### Two clocks and three modes

Let T be an inclusive UTC cutoff at PostgreSQL microsecond precision. Capture it at snapshot start for current requests. For historical requests require an explicit offset and reject future cutoffs. GeneratedAtUtc is the actual decision creation time. Effective time describes the provider observation. Knowledge time describes local availability.

1. **Observed snapshot** freezes the committed rows visible in a repeatable-read transaction at creation, filtered by retrieval ≤ T. Record the snapshot mode. A concurrent late commit can change a later reconstruction.
2. **Retrieval reconstruction** filters retained records by RetrievedAtUtc ≤ T before choosing winners. Retrieval is a proxy for knowledge. A timestamp assigned before commit, later backfill, deleted evidence or a changed link can distort the past. Label this mode approximate in every response. Re-extract from retained raw evidence with a pinned parser to answer what could have been derived. Do not claim the derived row existed then.
3. **Stored replay** uses the saved manifest, feature vector and policy only. Return the original result even if live data changes. Strict operational history requires a contemporaneous frozen snapshot or future visibility and transformation history. Reject unsupported strict requests. Never manufacture knowledge dates from run completion.

Use canonical external CVE and provider code as primary identity. Verify payload CVE and typed child identity. A null link is acceptable. A contradictory link requires quarantine and review for current use. For reconstruction avoid using later links, current names, source flags, summary values or deletion timestamps as historical features. Enforce current access restrictions separately. Proposed deletion policy suppresses new NVD contributions for either deletion marker, records a visibility limitation, and allows independently valid KEV/EPSS. Exclude such censored cases from historical benchmarks. Disabled providers retain admissible prior observations. Display present enablement separately without inferring past outage.

### Provider rules

| Provider | Effective semantics and deterministic selection |
|---|---|
| NVD | Require publication ≤ T and LastModifiedUtc ≤ T with modification ≥ publication. Verify against original fields. Rank eligible snapshots by modification, retrieval, record ID descending. Missing chronology is unverified and ineligible for temporal scoring. A future revision cannot replace an older eligible one. If the winning revision lacks usable metrics, report the gap. Never splice in an older score. |
| EPSS | Require ScoreDate ≤ UTC date of T and local retrieval ≤ T. A date represents a day, never a proven midnight release. Rank by ScoreDate, RetrievedAtUtc, SourceRecordId descending. Same-day revisions remain visible. Use EpssScore directly and expose Percentile as context. A late older day does not displace a newer day. |
| CISA_KEV | Read cveID and dateAdded from the original entry after schema validation. Require DateAdded ≤ UTC date of T and retrieval ≤ T. DateAdded dates listing, not exploitation onset or revision. Order entry revisions by retrieval then ID descending, retaining all prior positives. Report “observed listed by T” and last retained evidence time. A changed dateAdded is a discrepancy. No inference of continued membership or removal from silence. |

For date-only observations also check that the day is consistent with retrieval under the UTC convention. Quarantine impossible chronology and report it. A provider timestamp without offset needs an explicitly documented parser convention or remains unknown. Reject a newer invalid value at the winning effective position without quietly substituting an older valid value. Record unorderable candidates separately and flag uncertainty. Do not expose post-cutoff retrievals, even in exclusion counts.

For NVD choose valid base metrics in descending version preference 4.0, 3.1, 3.0, 2.0, then Primary, Secondary, unspecified, then policy-approved contributor order, ordinal contributor and EvidencePath ascending, finally row ID ascending if available. Start with equal contributor authority. Equal-authority conflicting values within one version/type require review before using lexical tie-breakers. Lexical ordering selects equivalent representations only. Preserve version and vector. Compare a 3.1-only cohort separately because scaling does not harmonize versions.

Verify UTF-8 payload hash before extraction. For current reads require matching normalized CVSS and EPSS rows and verify values at storage precision. Missing rows yield unavailable features, including raw-only evidence. KEV uses a dedicated read-only raw extractor because the generic parser lacks membership. For reconstruction pin raw extractors for all three and record extraction mode. Never substitute mutable summary scores. If a parser cannot support an old shape, record the gap. A raw-only reconstruction and an observed snapshot answer different questions.

Store effective age and retrieval age separately. Trial freshness policy marks EPSS older than seven UTC days stale and excludes it from continuous scoring. Flag NVD and KEV retrieval ages over 90 days for review without erasing severity or historical listing. These are experimental thresholds. Deduplication means old retrieval does not prove a failed refresh. Compare changes between stored assessments only with matched policies and modes, separating revisions, new evidence and aging.

## 5. Candidate mathematical scoring models

Use decimal arithmetic. Let C = CVSS base / 10 for valid base in [0,10], E = EPSS score in [0,1] and K = 1 for verified listing evidence. Reserve K = 0 for documented nonmembership in a complete applicable catalog snapshot under a separate snapshot-membership experiment. That experiment requires a complete catalog artifact with provenance and a consistent definition of K for both classes. Current positive-only data cannot supply that zero. Never combine historical positives and current nonmembership as if they were the same variable.

C represents technical severity. E is the provider's exploitation probability estimate for its prediction horizon. K records catalog evidence of known exploitation. None captures local impact. Priority points range from 0 to 100 and have no probability interpretation. Keep exact decimal inputs, compute the numerator before division, round displayed totals to two decimals using midpoint-to-even and retain numerator and denominator for audit. Compare unrounded ratios by cross multiplication. Break final ranking ties by canonical CVE ordinal ascending.

### A. Severity baseline

S_A = 100 C. Require C, otherwise abstain. A valid zero scores zero. The only contribution is severity scaled to points. This assumes severity alone is adequate for ordering. It is transparent and robust to absent exploitation feeds but cannot distinguish equally severe cases by exploitation. Compare on matched cases and by metric version, reporting coverage and ties.

### B. Weighted fusion experiment

Use candidate weights w = (0.35, 0.40, 0.25) for (C,E,K). For eligible set A let D = Σ wᵢ over A. Each contribution pᵢ = 100 wᵢ xᵢ / D. S_B = Σ pᵢ. Require both C and E for a published continuous fusion score. Exclude unknown K and disclose D and the coverage pattern. D = 0 always abstains. Separately test strict complete cases where all three are supported. With local positives alone this subset is selected and unsuitable for general conclusions.

Assumes linear tradeoffs and comparable scaling. Contributions explain the total, but a small E can be overwhelmed by C, and a binary K can duplicate exploitation information already reflected in E. Under available weights, adding K = 1 to an otherwise unknown listing raises the score by 0.25 × (100 − prior score). It cannot guarantee first priority. Compare fixed cohorts, inspect rank reversals and vary weights. These weights are hypotheses only.

### C. Recommended pilot with a priority rule

S_C = 100 (35 C + 40 E) / 75 when both are eligible. Use a lexicographic queue with the following order.

1. Verified KEV positive → urgent review, irrespective of numeric eligibility.
2. Remaining complete C,E pairs → standard scored review.
3. Remaining cases → insufficient evidence, dedicated triage queue with its own review budget.

Within urgent review order scored cases by S_C descending, then unscored cases by CVE, with an explicit same-tier review obligation for both. Never present unscored as lowest risk. Escalate unresolved potential positives to a separate human review flag. KEV contributes a rule trace and zero numeric weight. This avoids stacking a bonus and override. The rule assumes known exploitation warrants intervention and may crowd out emerging threats. Evaluate queue capacity, displacement and independent incident outcomes. A combined bonus and override adds duplicated influence and is deferred unless independent evidence justifies it.

## 6. Missing data and conflicts

| State | Interpretation and action |
|---|---|
| Missing | No matching local observation or absent field. No numeric substitution. |
| Unknown | Evidence cannot establish the proposition, for example KEV status after a partial import. |
| Unavailable | Required representation or authorized source inaccessible, including absent normalization. A database failure aborts the request. |
| Invalid | Failed identity, range, schema, integrity or chronology. Quarantine with a reason. |
| Stale | Effective or retrieval age exceeds a named threshold. Apply section 4 per provider. |
| Conflicting | Comparable observations disagree. Record alternatives and resolution status. |
| Valid zero | Explicit measured zero with valid provenance. Include weight and coverage. |

Store a primary disposition and independent flags so stale and conflicting can coexist. Track source presence, parse success and feature eligibility separately. Local KEV silence yields missing observation and unknown status. Even verified catalog absence establishes only nonlisting in that snapshot. Exploitation may have occurred.

Available-weight normalization preserves scale but can promote a lone high severity to near 100 or depress priority to a tiny lone EPSS. Zero filling rewards collection gaps with lower scores. Strict complete cases sacrifice coverage and can select mainly listed CVEs. Recommend the two-input gate, positive-only override, explicit abstention, baseline display and separate incomplete queue. For sensitivity show possible fixed-weight bounds by replacing unknown terms with their extrema, clearly labeled as bounds, never observations. Compare across coverage groups with caution.

Resolve only like-for-like disputes. A high C and low E answer different questions. Different CVSS versions and contributors are alternatives. A later EPSS retrieval on the same day is a revision under the proposed policy. Equal retrieval and day with different scores yields a deterministic representative by ID but blocks numeric use. Equal NVD revision times with incompatible metrics, a typed/raw mismatch or identity disagreement blocks the affected signal. Different KEV dates with independently verified positives preserve listing and flag disputed timing. A failed hash excludes the affected record and triggers integrity review. Preserve every candidate, reason code, rule, chosen representative and unresolved consequence in the trace. Never update ingestion rows.

## 7. Evidence quality and confidence

Report a vector, with no synthetic probability or risk multiplier.

- **Coverage** gives usable C,E count / 2 and separately KEV status, observed provider count / 3 and active weight mass. A missing catalog is distinguishable from measured nonmembership.
- **Completeness** gives required fields present / required fields per extractor and candidate counts. Catalog scope is partial or unknown unless proven complete.
- **Freshness** gives effective and retained retrieval ages, missing dates and threshold flags.
- **Reliability** records provider code, approved purpose, validation and integrity status. No invented provider accuracy coefficients. Source identity and hash alone do not authenticate the publisher.
- **Consistency** gives unresolved and resolved conflicts by feature. **Provenance** gives linked, hash-verified contributions / total contributions. **Normalization** gives required, matched, missing and reconstructed features. Empty denominators return null.

Proposed labels are insufficient for abstention, review for material conflicts, staleness or incomplete lineage, and supported for eligible unflagged decisions. Preserve all reasons even if insufficient takes precedence. An urgent unscored case can have strong listing evidence and insufficient continuous inputs. Display both. These are observables and policy judgments, not statistical confidence intervals.

## 8. Proposed ER diagram

```mermaid
erDiagram
  ThreatSource ||--o{ SourceRecord : supplies
  Vulnerability o|--o{ SourceRecord : optionally_links
  SourceRecord ||--o| VulnerabilityEpssScore : supports
  SourceRecord ||--o{ FusionAssessmentEvidence : referenced_by
  FusionAssessment ||--o{ FusionAssessmentEvidence : freezes
  FusionAssessment {
    bigint Id PK
    varchar CveId
    timestamptz AsOfUtc
    text PolicyVersion
    char Fingerprint UK
    jsonb Decision
  }
  FusionAssessmentEvidence {
    bigint AssessmentId PK,FK
    bigint SourceRecordId PK,FK
    char PayloadHash
    jsonb Observation
  }
```

## 9. Proposed persistence model

Two new tables suffice. Use PostgreSQL types below. All fields required unless marked nullable. No FK to Vulnerability or CisaKevEntry. External CVE identity survives missing or later-created NVD rows. Existing records remain the raw archive.

### FusionAssessment

| Columns | Contract |
|---|---|
| Id bigint generated identity PK, CveId varchar(50) | Canonical CVE with database regex matching CveIdValidator. |
| AsOfUtc timestamptz, GeneratedAtUtc timestamptz, Mode text | Check AsOfUtc ≤ GeneratedAtUtc and mode in observed, reconstruction. Replay reads the existing row. |
| PolicyVersion text, EngineVersion text, PolicyHash char(64), Policy jsonb | Nonempty versions, immutable resolved policy including algorithms, parser versions, priorities, weights, thresholds, tie rules, rounding and schema versions. |
| Fingerprint char(64), ResultHash char(64) | Unique fingerprint. Check all hashes against 64 uppercase hexadecimal characters. ResultHash covers canonical decision output excluding generated identity and time. |
| Tier text, Score numeric(5,2) nullable, Quality text | Tier in urgent, standard, insufficient. Quality in supported, review, insufficient. Check score within [0,100] if present. Standard requires score, insufficient forbids it, urgent allows either. |
| Decision jsonb | Object containing provider states including empty sets, feature vector, exact arithmetic, eligibility, conflicts, quality, policy rule IDs, explanation and input manifest digest. |

Check both JSON columns are objects. Validate versioned inner schemas and cross-field consistency in the writer. Index (CveId, Mode, PolicyVersion, AsOfUtc DESC, GeneratedAtUtc DESC, Id DESC) for latest and history. Add a cross-policy index only after measuring. Never enforce uniqueness on CVE and cutoff alone. A correction can legitimately change the manifest.

### FusionAssessmentEvidence

| Columns | Contract |
|---|---|
| AssessmentId bigint, SourceRecordId bigint | Composite PK and respective FKs to FusionAssessment.Id and SourceRecord.Id, both ON DELETE RESTRICT. Reverse index (SourceRecordId, AssessmentId) supports audit. |
| SourceCode text, ExternalRecordId text, PayloadHash char(64), RetrievedAtUtc timestamptz | Frozen identity, stored digest and retrieval. Check nonempty identifiers and hash format. Record computed digest and comparison separately in Observation. |
| EffectiveAtUtc timestamptz nullable, EffectiveDate date nullable | At most one non-null. Both null when undated. Preserve day precision. |
| Disposition text, Observation jsonb | Check disposition in selected, alternate, excluded, disputed and JSON object type. Store candidate values, original paths, typed IDs if used, contributor, version, extraction mode, integrity, reasons and feature references. |

One row per considered in-bound record including superseded and rejected candidates. Multiple metrics share the record row. Missing providers have no fabricated child. Validate retrieval ≤ cutoff, source ownership, feature references and selected effective dates across rows before save. A known raw-only CVE may have an insufficient assessment. Require at least one retained in-scope record for creation. A summary alone cannot support persistence.

### Reproducibility and idempotency

- Store signals and conflicts inside immutable versioned JSON because they belong to one calculation. Split FusionAssessmentSignal or FusionAssessmentConflict only if cross-assessment analytics warrant relational queries. Embed the policy plus digest, with an append-only version-to-digest mapping in the release registry. Introduce FusionPolicyVersion only for database-managed policy lifecycle. Archive executable source/build identifiers and parser fixtures per release. JSON alone cannot rerun retired code.
- Canonicalize UTF-8 input with ordinal sorted keys, explicit nulls, invariant decimal strings without redundant zeros, UTC microseconds, ISO dates, ordered record IDs and sorted metric paths. Hash the canonical bytes with SHA-256. Include CVE, T, mode, engine/parser versions, policy digest, input values, presence states, effective and retrieval times, hashes, exclusions and decision-relevant visibility. Exclude generated IDs, generation time and volatile presentation metadata. Keep raw payload hashing separate from canonical hashing.
- Use one consistent read transaction and one graph save for creation. On the named uniqueness collision roll back, re-read in a fresh scope and compare canonical inputs and result digest. Return existing only on equality. Divergence is an integrity incident. Bound serialization retries and retain the original cutoff. A new implicit “now” gives a new assessment. Clients retrying must supply the same T and policy for semantic deduplication. Changed evidence creates a new fingerprint. If exact request replay across changed inputs is required, add a separate request key contract.
- Deny updates and deletes on both tables to the application role. Use insert/select only, no cascading removal or soft-delete mutation. Corrections append. Recheck saved hashes against raw text during audit. A changed payload prevents verified raw replay even when frozen feature replay still works. A digest stored beside data is an integrity check, not independent tamper proof.

## 10. Explanation and provenance contract

Persist a structured explanation with the result. Each feature has a stable key, unit, original value, source record and field path, optional normalized row ID, transformed value, eligibility and reason, weight, denominator and contribution. Every provider-derived rule references the same evidence keys. Missing features reference bounded search scope and absence reasons without a false source ID. Include alternatives, conflict participants, decision rule IDs, output tier, score, rounding residual, quality, cutoff, generation time, mode and policy/build digests.

Extend by composition around ProvenanceDto with frozen hash, effective precision and extraction details. Render from stored values. A current join must never silently change an old explanation. Expose candidate disposition even when its contribution was zero. Keep raw payloads out of normal responses. Detail can refer to existing evidence reads by ID. “Available” means all retained candidates visible under the recorded scope, never all information worldwide.

## 11. Proposed CQRS and API contracts

Use base route `/api/fusion/{cveId}`. These operations do not exist today.

| Method and suffix | MediatR request | Result |
|---|---|---|
| POST /preview | PreviewFusionAssessmentQuery | 200 FusionDetailDto with null persistence ID, no write. POST accepts the same structured options as creation. |
| POST /assessments | CreateFusionAssessmentCommand | 201 FusionDetailDto with Location or 200 existing identical assessment. |
| GET /assessments/latest | GetLatestFusionAssessmentQuery | 200 FusionSummaryDto for greatest AsOfUtc, then GeneratedAtUtc, then Id descending within mode and policy. |
| GET /assessments | ListFusionAssessmentsQuery | 200 paged summaries in the same order, empty page allowed. |
| GET /assessments/{id} | GetFusionAssessmentQuery | 200 frozen FusionDetailDto with explanation, conflicts and provenance. |

- Proposed request body has mode, optional asOfUtc, optional policyVersion. Default observed mode captures current time. Explicit past cutoffs use reconstruction. For retryable creation use explicit reconstruction T or a future request-key mechanism for observed writes. Require cutoff in reconstruction and disallow client cutoff in observed mode. Resolve omitted version to a single approved release and echo it. No arbitrary formulas.
- Latest defaults to observed and the approved policy with optional mode, policyVersion and inclusive asOfTo. History allows all versions and modes with explicit filters, inclusive asOfFrom/asOfTo, pageNumber starting at 1 and pageSize default 20, maximum 100. Validate range order and checked offsets. Return items, totalCount, pageNumber and pageSize. Freeze an upper generation bound across pages for repeatable browsing. Detail requires positive long ID and CVE ownership.
- FusionSummaryDto contains id, cveId, mode, cutoff, generated time, version, tier, nullable score, eligibility, quality and fingerprint. FusionDetailDto adds section 10 fields, provider availability and reconstruction limitations. Return a preview with insufficient status for known but unusable evidence. Unknown CVE under the requested scope or missing stored item gives 404. Avoid revealing future-only CVEs. Summary-only current creation gives 409 for lack of traceable input. Invalid identifier, timestamp, pagination or unsupported options give 400. Retired unavailable policy or unsupported strict history gives 409. Ordinary signal conflicts remain explainable results. Use sanitized ProblemDetails with stable codes, 503 for database failure and 500 for internal integrity divergence. Propagate cancellation.
- Proposed `Controllers/FusionController.cs` validates transport, canonicalizes CVE with trim and invariant uppercase then CveIdValidator, dispatches and maps results. Use one matching Handler class per request under `Application/Features/Fusion/Commands/` or `Queries/`. DTOs live in `Application/DTOs/Fusion/`. Preview and create share IFusionAssessmentService in `Application/Interfaces/Services/`. Read handlers use IFusionAssessmentRepository directly. Put both repository ports in `Application/Interfaces/Repositories/` and implementations in `Infrastructure/Repositories/`. A scoped transaction coordinator in infrastructure owns consistent reads and save boundaries. Use traditional constructors, private readonly fields, explicit method bodies, CancellationToken and no-tracking projections. Register through existing DI modules. Protect creation with an approved write-access policy before exposure.

## 12. Worked examples

**Entirely hypothetical fixtures.** CVE-2021-44228 is a project example identifier only. No numbers, dates, paths or IDs here claim actual provider values or database reads.

Assume reconstruction at 2026-06-10T12:00Z generated on June 12 using experimental policy p1. Record 101 has an eligible NVD 3.1 Primary base 9.0 modified June 5 and retrieved June 6. Record 102 has June 9 EPSS 0.60 retrieved June 10 at 08:00Z. Record 103 reports KEV dateAdded June 1 and was retrieved June 3. Assume all pass integrity checks.

| Model | Calculation and explanation |
|---|---|
| A | 100 × 0.90 = 90.00 severity points from 101. |
| B | 31.50 from 101 + 24.00 from 102 + 25.00 from 103 = 80.50 points. |
| C | 31.50 / 0.75 + 24.00 / 0.75 = 42 + 32 = 74.00 points. Record 103 triggers urgent review. C,E coverage 2/2. |

A June 8 EPSS observation retrieved June 10 at 11:00 loses to June 9. A June 9 correction received June 11 cannot affect the June 10 result. For a later cutoff the correction can win. The original assessment remains unchanged.

- Remove 103. Local listing status is unknown. B becomes 74.00 with active mass 0.75. C becomes standard at 74.00. Fixed-weight hypothetical bounds are 55.50 through 80.50.
- Keep 103 and remove 102. A remains 90.00. B and C abstain numerically. C remains urgent with coverage 1/2. With only 103 and no Vulnerability row it remains urgent at 0/2.
- Replace 102 with explicitly measured zero and omit 103. C gives 42.00 with coverage 2/2. A missing EPSS would instead yield null. A same-time contradictory EPSS pair blocks E and adds a review reason.

## 13. Scientific evaluation methodology

### Pre-register the questions

Does multi-source scoring improve review yield over severity or EPSS alone at a fixed budget? How sensitive are decisions to collection gaps, chronology and policy choices? Separate ranking utility, rule behavior and system correctness.

1. Assemble a dated cohort of CVEs observable by each cutoff with retained raw hashes, NVD revisions, daily EPSS history, and independently archived complete dated KEV snapshots before and after each cutoff. Record selection criteria, time span, parser and feed versions, missing days and manifest hashes. Prefer prospective frozen snapshots. A historical download today cannot establish prior local availability. Report any provider-effective simulation separately. Without complete follow-up, limit claims to offline correctness and descriptive comparisons.
2. Use chronological development, validation and locked final periods. For a trial 30-day horizon leave a full outcome window between partitions. Freeze weights, thresholds and budgets before final evaluation. Exclude prior listings using complete cutoff catalogs. Label first observed addition in (T,T + 30 days] as positive. Require complete follow-up, censor ambiguous dates, and treat other cases as no observed addition. Never derive features from later revisions, current catalog fields, future links or future normalization metadata. Audit minimum and maximum timestamps per split.
3. Compare A, EPSS-only 100 E, B, C and a simple equal-weight C,E model on the same eligible CVEs. Also report total population coverage, abstentions, urgent-only cases and operational queue performance under a fixed triage budget. Separate comparisons where missingness changes the population. Use one index cutoff per CVE for the primary analysis or cluster repeated observations by CVE and time block.
4. **Identification limit.** On previously unlisted CVEs the override cannot fire and K is constant or unavailable. B and C can have identical rankings. This test estimates prediction of future listing, not the benefit of acting on known exploitation. Test the rule separately with predefined fixtures and displacement at fixed capacity. For empirical benefit obtain independent dated incident or remediation outcomes with consistent ascertainment across listed and unlisted cases. Without them report policy behavior only.
5. For budget k report precision@k (observed additions in top k divided by k), recall@k (captured additions divided by total additions), lift over cohort prevalence, average precision and binary NDCG@k. Fix k within cohort size, show prevalence and event counts, report undefined metrics when denominators vanish. Compare paired changes with CVE-cluster bootstrap intervals where sample size permits. Show time-block variation and ties. No invented measurements.
6. Ablate each feature and override, holding cohort fixed and explicitly relaxing gates for single-feature baselines. Sweep nonnegative weights summing to one in 0.05 increments on development data, include the proposed point, vary freshness windows and CVSS precedence. Measure top-k overlap, rank correlation and queue movement. Mask random observations and simulate provider outages, partial catalogs, delayed arrivals and selective missingness. Compare strict, available-weight, bounded and triage strategies.
7. Test invariance under row permutations, culture, rerun, serialization and changed live state. Inject future rows, same-day corrections, deleted targets, missing normalized children, hash mismatch and legitimate zeros. Recompute payload hashes, verify every contribution path and tie explanation, and compare canonical fingerprints and result hashes. Validate rollback, concurrent duplicate creation and ambiguous commit recovery on isolated PostgreSQL with separate scopes.
8. Benchmark pure computation separately from read, hash, save and API latency on documented hardware and seeded volumes. Vary revisions per CVE, candidate size, cold/warm runs and concurrency. Measure p50/p95, throughput, allocations, SQL count, plans, scanned rows and storage per assessment. Compare with current read paths only for comparable work. Set budgets after pilot measurements.

KEV additions reflect discovery, reporting, curation and delays. They miss exploitation and can favor visible products. Targeted ingestion, incomplete historical revisions, short follow-up and changing EPSS versions bias estimates. A good ranking does not establish calibrated probabilities or causal remediation benefit. Only assess probability calibration with a matching event definition, horizon and representative labels, using reliability plots and Brier score for actual probability forecasts. Never interpret priority divided by 100 as such a forecast.

## 14. Implementation roadmap

All paths below are anticipated changes after approval. Test paths are relative to tests/ThreatusionProj.Tests/. Keep the requested boundaries. Specify the trace schema in 5B and emit decision reasons from 5C so 5E can render them without reverse engineering.

| Phase and dependencies | Expected files and deliverable | Acceptance and tests | Decision gate |
|---|---|---|---|
| 5B Fusion persistence and database schema, after design approval | Entities/FusionAssessment.cs and FusionAssessmentEvidence.cs, Data/Configurations/ mappings, ThreatFusionDbContext.cs, future reviewed migration, repository and policy schema | FusionPersistenceTests.cs and isolated PostgreSQL tests verify optional NVD identity, checks, restrictive FKs, duplicate races, rollback and canonical round trip | Approve retention, JSON contract, version registry and migration environment |
| 5C Evidence selection and feature extraction, after 5B contracts | Infrastructure/Repositories/FusionEvidenceReader.cs, Application/Fusion/EvidenceSelector.cs and provider extractors | FusionSelectionTests.cs covers cutoffs, revisions, equal timestamps, disabled sources, deletion, raw-only and translation. No future inputs or writes | Approve time modes, contributor order and visibility |
| 5D Risk scoring and confidence engine, after 5C feature contract | Application/Fusion/PriorityScorer.cs, EvidenceQualityAssessor.cs and policies | FusionScoringTests.cs checks worked arithmetic, bounds, zero, null, monotonicity within fixed eligibility, quality independence and culture invariance without EF | Select pilot weights, gates and aging thresholds |
| 5E Conflict resolution and explainability, after 5C–D | Application/Fusion/ConflictResolver.cs and ExplanationBuilder.cs, DTOs and replay fixtures | FusionExplanationTests.cs proves trace completeness, conflict precedence, preserved alternatives, recomputed totals and hash stability. Resolve conflicts before scoring at runtime | Approve disputed-positive escalation and public detail |
| 5F Fusion APIs and historical assessments, after 5B–E | Controllers/FusionController.cs, Application/Features/Fusion/, Application/Services/FusionAssessmentService.cs, DI modules and API documentation | FusionApiTests.cs verifies no-write preview, atomic creation, authorization, error mapping, stable pagination, latest ordering, replay after policy change and regression suite | Approve routes, access, request retry semantics and history limits |
| 5G Verification and scientific evaluation, after 5F and sufficient follow-up | FusionRegressionTests.cs, PostgresFusionTests.cs, proposed evaluation/ manifests, protocol, benchmark and report | Repeat isolated relational tests, reproduce locked rankings, report uncertainty, performance, missing outcomes and limitations. No empirical claim without adequate data | Approve dataset rights, horizon, budget, outcome and release criteria |

## 15. Risks and technical debt

- Current projections, mutable FK links and nonuniform soft-delete filtering can leak later information. Require independent CVE validation and explicit visibility decisions.
- Deduplication loses repeat sightings including a return to a previous payload. No selection algorithm can recover those events. Consider a future observation ledger only after demonstrating need.
- No run-to-evidence chain or historical completeness guarantee. A bounded CISA import cannot produce negative labels. A current enabled flag cannot date an outage.
- Reading every revision can be expensive. Inspect plans for external CVE lookups and measure manifest growth before adding indexes. Fail explicitly on resource limits instead of silently truncating history.
- Policy changes and parser drift threaten reproducibility. Retain release artifacts and immutable fixtures. JSON reduces table count but shifts validation to the writer. Raw retention and deletion obligations need reconciliation.
- Sequential idempotency is insufficient evidence of isolation. Existing PostgreSQL rollback and concurrent import behavior remain unverified. Fusion uniqueness protects only its own writes.

## 16. Open decisions requiring approval

1. Approve the urgent KEV queue and dual-input continuous gate, including reserved capacity for urgent unscored and incomplete cases. Keep experimental weights out of production defaults pending evaluation.
2. Approve approximate retrieval reconstruction and prospective frozen snapshots, or fund additional visibility history for strict as-of claims.
3. Confirm CVSS version and contributor priorities, stale windows, disputed positives, disabled-provider treatment and whether deletion suppresses NVD alone or the entire CVE.
4. Approve two append-only tables, evidence retention, policy archival, access control and whether a separate request key is needed.
5. Choose the cohort, outcome horizon, complete KEV archive, independent incident data if available, review budget and minimum evidence for scientific claims.
6. Authorize Phase 5B separately before any implementation or migration.

## 17. Scope compliance

Phase 5A is a local, read-only architecture review with this Markdown file as its sole deliverable. No application, entity, DTO, test, dependency, migration, schema, Swagger, ingestion or normalization changes. No Supabase connection, live provider requests, secret inspection, application shutdown, build, test execution, commit or push. No Phase 5B work has begun.

## Phase 5D original amendment (quality rule superseded below)

Approved Phase 5D amendment (2026-12-30). Round final scores to two decimals using MidpointRounding.ToEven, retaining section 5 and superseding the AwayFromZero suggestion. Section 7's blanket insufficient label for numerical abstention is superseded. With incomplete coverage, a verified positive and enabled KEV override supply an actionable basis for urgent, null score and review. Otherwise incomplete coverage means insufficient tier and quality. This supersedes the earlier suggestion to grant review on a disabled override. Retain the listing regardless. Complete continuous evidence without material limitations is supported irrespective of tier. KEV never changes numerical points.

## Phase 5D final correction — governing rules

Final Phase 5D review correction. This supersedes the earlier amendment tying quality to an enabled override. With fewer than two eligible continuous inputs, a verified historical KEV positive always gives review quality. Without that positive, quality is insufficient. Complete coverage gives supported unless material limitations require review. Preserve flags in every case. The switch changes priority only. A disabled override with incomplete coverage and a verified listing therefore yields insufficient tier, null score and review quality. Midpoint-to-even remains binding.

KEV changes no operational points. Section 5B's separate experimental comparison uses weights 0.35, 0.40 and 0.25, requires eligible C and E and includes K only for verified positives. Unknown status omits K from both sums. Negative membership remains unsupported. Operational ranking uses descending exact ratios within tiers and ordinal CVE ties.
