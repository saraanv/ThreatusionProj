# Phase 5F.1C — Canonical serialization and hashing

## 1. Executive summary

**Phase 5F.1C has been independently reviewed and approved for continued development.** The offline v1 implementation reconstructs an assessment from a detached parent and its children without consulting mutable evidence. All 18 synthetic cases round-trip. Phase 5F.2 requires separate explicit instruction.

### Independent review and approval record

The reviewer inspected all 18 synthetic fixture files outside the C# implementation and reported the following independent Python results.

| Check | Passed |
|---|---:|
| PolicyHash | 18/18 |
| Fingerprint | 18/18 |
| ResultHash | 18/18 |
| Total SHA-256 comparisons | 54/54 |
| Canonical JSON matched independent compact, sorted serialization | 54/54 |
| Evidence ownership | 18/18 |
| Reconstructed candidates matched retained candidates | 18/18 |

Frozen result fingerprint and policy hash references matched their parent values. Fixtures 01 and 12 confirmed that moving the cutoff by one microsecond changed the fingerprint while preserving the operational score of 74. These findings apply to the supplied fixtures.

Section 25 preserves the earlier C# Release build and test results. The independent review did not rerun the complete C# suite or live PostgreSQL integration tests. The previously reported database baseline remains 22 tables and five applied migrations. Live JSONB round trips, transaction recovery, concurrent persistence, append-only enforcement and maximum-size performance remain unverified.

## 2. Existing implementation inspection

The committed Phase 5A architecture, 5B.1 model and 5B.2 migration describe immutable history and semantic deduplication. The 5C, 5D and 5E reports and code define the retained evidence, authoritative decision and explanation respectively. The 5F.1 review identified a single-hash blocker. The approved 5F.1A amendment and subsequent deployment supersede those earlier column proposals.

FusionContracts, FusionExtractor, NvdMetrics and FusionPreparer define the input boundary. ScoringInput sorts and validates prepared features. FusionScoringPolicy registers exact settings. FusionScoringEngine and EvidenceQualityEvaluator produce separate numerical and quality facts. OperationalQueue supplies ordering outside this contract. ExplanationInput validates existing results and references. FusionConflictAnalyzer and FusionExplanationBuilder produce the linked explanation. The new code consumes that output directly. Existing fusion tests provide synthetic inputs and offline model comparisons.

## 3. Amended schema compatibility

Checked both entities, configurations, PostgreSQL snapshot and `20261230164052_AmendFusionEvidenceIntegrity`. The user reported 14 parent and 8 child explicit checks, 22 tables, five migrations and empty assessment tables. This phase did no live inspection.

Option B uses nullable text OriginalPayloadHash and ComputedPayloadHash plus required IntegrityStatus of length 16. EvidenceIntegrityPersistence.Validate preserves the exact original received by Phase 5C, including empty, whitespace, lowercase and overlength text. Earlier fixed-width SourceRecords storage can already have changed what reaches Phase 5C. There is no recovery of pre-storage bytes.

Missing means null or empty. Malformed means any other noncanonical original. Valid and mismatch require canonical uppercase SHA-256 digests with equal and unequal values respectively. The helper permits unavailable computed digests for missing or malformed originals. CandidateDecision requires a computed digest and Phase 5C supplies one even on early failure. V1 rejects losing that value. Phase 5C hashes the raw UTF-8 payload before parsing. This layer never receives or reserializes that payload.

## 4. Files created and modified

- Added `Application/Fusion/FusionCanonicalSerializer.cs` and `Application/Fusion/FusionPersistenceProjection.cs`.
- Added `tests/ThreatusionProj.Tests/FusionAssessmentIdentityTests.cs`, [18 source-tree fixtures and verify.py](tests/ThreatusionProj.Tests/Phase5F1C/).
- Added this report and updated [the historical review](Phase5F1-CanonicalSerializationAndAssessmentIdentity.md). No prior tests or runtime pipeline files changed.

## 5. Component responsibilities

FusionCanonicalSerializer implements the typed JSON profile, semantic readback and incremental SHA-256. FusionAssessmentIdentity.RegisteredPolicy resolves the immutable policy. Preview identifies prepared input alone. Freeze checks the supplied explanation and returns canonical input, the full explanation and immutable FusionPersistenceProjection. Restore validates stored projections and rejoins the graph. All four operations are pure. No services or registration are needed.

## 6. Architecture

```mermaid
flowchart TD
  P[Registered settings and versions] --> H[PolicyHash]
  H --> I[Canonical prepared input]
  F[Validated features including candidates] --> I
  I --> K[Fingerprint]
  E[Phase 5E explanation] --> R[Compact result]
  K --> R
  R --> D[ResultHash]
  D --> A[Frozen parent]
  H --> A
  F --> B[Candidate observations]
  K --> B
  A --> V[Restore and verify]
  B --> V
  V --> X[Full explanation and canonical input]
```

## 7. Canonical encoding specification

ThreatFusion format 1 is application-specific JSON. No RFC 8785 conformance is claimed. Exact schemas are the four named document records in FusionAssessmentIdentity and their public nested record properties, including PriorityScore. V1 binds these names and types. Adding a public serialized member changes the contract. Freeze old DTO shapes before evolving them. Golden fixtures detect drift.

- UTF-8 without BOM, no surrounding whitespace or newline. Every document root is an object. Sort every object's decoded keys by ordinal UTF-16 code units, including maps. Names are case sensitive. Reject duplicate decoded names, unknown members, missing properties including nullable ones, invalid types and undefined enums. Null is explicit `null`. Empty arrays are `[]`.
- Preserve array order. ScoringInput orders candidates by numeric record ID, providers by ordinal code and limitations ordinally. Retain Phase 5C ranked metric order, provider reasons, Phase 5D contribution positions and ordered reasons, Phase 5E feature, trace, participant, issue, guidance and rule sequences. The stored child collection is unordered and joined by ID.
- Booleans are `true` and `false`. Signed integral fields use invariant base ten with no leading plus, zero padding or fraction. Enum values use exact declared names as strings. Database labels separately use invariant lowercase.
- Decimal values are strings with invariant fixed notation, up to 28 fractional digits, no exponent, no redundant fractional zeros and no trailing point. Both signs of zero become `"0"`. No floating point conversion. The reader requires canonical decimal strings and rejects precision loss by round-trip comparison.
- Preserve Unicode without normalization. Escape quote and reverse solidus with a reverse solidus, use JSON short escapes for backspace, form feed, newline, carriage return and tab, then uppercase four-digit Unicode escapes for remaining controls below U+0020. Reject U+0000 and unpaired surrogates. Write other scalars literally. No HTML embedding is assumed.

## 8. Temporal encoding

UTC only, invariant `yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'`. DateOnly uses `yyyy-MM-dd`. TimeSpan uses invariant .NET constant format `[-][d.]hh:mm:ss[.fffffff]`. Keep EPSS and KEV calendar days distinct from instants. Cutoff is inclusive. FusionRequest floors to microseconds and Phase 5C compares similarly floored retrieval instants before counting records. Cutoff and retrieval must fit microsecond columns.

FusionExtractor.Stamp already floors NVD published and modified times to microseconds. Lost source fractions cannot be inferred. Any finer precision actually delivered in a retained timestamp, including snapshot metadata, survives in JSON at 100 ns resolution. The effective timestamp column is explicitly floored for indexing. Restore compares that projection and uses the exact observation for historical facts. Generation time belongs exclusively to later orchestration.

## 9. Registered policy contract

PolicyDocument holds Settings and Versions. FusionPolicyCatalog.Validate enforces record equality including nested freshness and comparison records. Settings includes engine and policy identifiers, schema, C and E weights, coverage, override, all day thresholds, scale, midpoint mode, CVSS, EPSS, weighted and operational models, quality rules, experimental status and the separate experimental KEV model with its three weights. Pilot, Equal, Scaled and WithoutOverride are distinct registrations.

Versions binds format 1, selection-v1, raw-v1, paired-v1, scoring-v1, explanation schema 1 and english-v1. The selection and scoring identifiers pin current semantics. Change the corresponding identifier for changes to extraction, parser behavior, precedence, validation, scoring, quality or rendering. Register new policy and engine versions for changed settings or decision semantics. Change format and domain versions for incompatible encoding or document changes. Keep older readers and registrations available.

## 10. PolicyHash specification

All three domains use uppercase hex of SHA-256 over ASCII prefix, one zero byte, then canonical UTF-8 bytes. There is no length prefix, BOM or final newline. PolicyHash uses `ThreatFusion/Policy/v1` followed by the separator and PolicyDocument.

## 11. Canonical fingerprint input

InputDocument contains Versions, PolicyVersion, EngineVersion, PolicyHash and the complete validated PreparedFeatures. It retains the canonical CVE, cutoff, mode, freshness, coverage, provider states, counts and representatives, eligible C and E, nullable KEV positive and date, limitations and every selected, alternate, excluded and disputed candidate. Candidate facts include both hashes, integrity, identities, extractor, parsing, chronology, ages, normalization, disposition, validation reasons, raw observations, paths, ranked alternatives, row IDs, stored mismatches and snapshot facts where retained.

Only the consequences of visibility, link, deletion and normalization checks that survive preparation are available. The original mutable flags, absent normalized rows, complete historic provider inventory, unseen revisions and exact historical commit order cannot be recovered. No future counts, invented missing-provider records, payload JSON, final score, tier, prose, fingerprint, result digest, request ID, generated key or generation time enter this document.

## 12. Fingerprint specification

Use prefix `ThreatFusion/Input/v1` and InputDocument as specified in section 10. Equality identifies equivalent retained canonical input under the usual digest assumptions. Different evidence outside the retained representation may be indistinguishable.

## 13. Idempotency semantics

The unique Fingerprint index supports content deduplication. HTTP request replay needs a separate contract. Explicit historical cutoffs can be replayed with the same retained inputs. Independently captured observed cutoffs can differ even for unchanged evidence. Preserve the original cutoff during retries. No request keys are stored.

## 14. Frozen result contract

ResultDocument contains Versions, PolicyHash, Fingerprint and the Phase 5E explanation with the candidate array replaced by an empty join slot. It retains the authoritative scoring policy, feature summary, model baselines, exact numerators, denominators, residuals, displayed and exact contributions, separate experimental comparison, nullable operational score, tier and priority rule, quality dimensions and flags, structured reasons, issues, participants, trace, guidance, limitations and all rendered text. Text is opaque, including any displayed decimal scale. Altering that text can change the result even when underlying numerical values compare equal.

## 15. ResultHash specification

Use prefix `ThreatFusion/Result/v1` and ResultDocument. The result binds policy and input transitively and directly. Its own hash and volatile metadata are excluded. Different results for one fingerprint require incident review. Never replace an earlier decision.

## 16. Parent persistence projection

FrozenParent carries CveId, AsOfUtc, Mode, PolicyVersion, EngineVersion, PolicyHash, Policy, Fingerprint, ResultHash, Tier, Score, Quality and Decision. Policy and Decision are canonical object strings. No ID or GeneratedAtUtc is allocated. Candidate data is recoverable through children, never by reversing a hash.

## 17. Evidence persistence projection

FrozenEvidence maps SourceRecordId, SourceCode, ExternalRecordId, original and computed digests, status, retrieval, optional effective instant or day, disposition and Observation. Each ObservationDocument holds Format, owner Fingerprint and exactly one CandidateDecision. Trace links feature, issues and rules by record ID in the parent. Participants carry paths and normalized IDs. This avoids repeating the candidate graph while retaining representative values for audit.

## 18. Frozen historical reconstruction

Restore checks version tuples, policy equality, owner fingerprint, child IDs, expected trace cardinality and the empty join slot. It inserts sorted candidate records and invokes the same validation and projection logic. Existing ExplanationInput and ScoringInput validate authoritative facts. Additional checks cover feature and representative correspondence, issue and trace links, participant paths, rule names, precision and disposition. Rebuilt documents, all three digests and denormalized columns must agree. Missing, duplicate, foreign or extra children fail. A future database adapter must also verify actual relational AssessmentId ownership.

No source reads, provider calls, preparation, scoring or explanation generation occur. Structural reconciliation cannot prove that a self-consistent supplied graph was authored by the approved engine.

## 19. PostgreSQL jsonb compatibility

Parse each document with duplicate detection before typed acceptance. Reorder object properties and remove formatting semantically. Integral JSON numbers can carry a zero-only fractional suffix. Reject exponential notation, nonintegral numbers and overflow. Decimal strings are exact. Typed re-encoding detects constructor normalization, omitted defaults and contradictory computed fields. jsonb may have already lost duplicate keys or original numeric spelling before readback. Validate before storage. Offline reorder tests do not establish live PostgreSQL behavior.

## 20. Persistence validation

FusionRequest validates uppercase canonical CVE syntax and length 50, UTC and defined mode. Registered policy and engine names are nonblank up to 100 characters. Generated digests are 64 uppercase hex characters. Stored values must equal them exactly. Enum-derived mode, tier, quality, disposition and integrity labels fit 16 characters. Validate score 0–100 and numeric(5,2) compatibility. Standard requires a score, insufficient requires null, urgent permits either. A zero score remains distinct from null. Disabled override can leave KEV-only evidence insufficient with review quality.

Require positive unique record IDs, nonblank source and external values within 30 and 150 Unicode scalars, consistent integrity triples and mutually exclusive effective date and timestamp. Preview permits empty evidence. Freeze requires at least one retained record in the CVE and provider scope and retains even invalid candidates. Database existence checks remain outside this contract.

## 21. Resource bounds

Phase 5C checks 2,048 rows, 4,000,000 UTF-16 units per payload and 16,000,000 total. Raw metric choices are capped at 8,192 per NVD record and the relational reader caps fetched stored metrics at 8,192 overall. Raw sizes cannot be rechecked from prepared facts. V1 enforces candidate and per-record metric bounds. JSON depth is limited to 32. An additional 128,000,000 UTF-16 unit ceiling applies separately to canonical input and combined policy, decision and observations. This allows expansion for escaping, alternatives and references while bounding accepted stored text before parsing. Oversize graphs fail as a whole.

SHA-256 consumes chunks of 8 KiB. Cancellation is checked at entry, validation and candidate boundaries. A single JSON conversion is synchronous. Typed documents, canonical strings and sorting still require memory, and output size checks occur after encoding. Measure peak allocations, worst-case expansion, cancellation latency and concurrent throughput before deployment.

## 22. Golden digest vectors

The three exact UTF-8 preimages for synthetic fixture 01 are the decoded strings below, each preceded by its section 10, 12 or 15 prefix and zero byte. Parse the outer fixture once and UTF-8 encode each field value without surrounding JSON quotes. The outer JSON and pretty-printed diagnostic views are outside the hash domains.

| Field | Expected SHA-256 |
|---|---|
| Parent.Policy | `9D29127EBCF6D69FEA8E9B6894D6B1C75832AE40381E702C036B63DF928132C5` |
| CanonicalInput | `782A95486BC403B22F99BD819F3BE45887D12FA0A51A365FB013F388E8E268AD` |
| Parent.Decision | `B9CBD2A440BFF5AE75B20D7BAFA2772B826B9B6DB2E3C2C4EB7EB984087E9537` |

Run `python tests/ThreatusionProj.Tests/Phase5F1C/verify.py`. The independent script uses Python json with compact sorted keys (all fixture keys are ASCII), compares exact bytes, hashes with hashlib, checks each owner and compares joined candidate data. All 54 digest comparisons succeeded. Repeated policy identities count once per fixture.

## 23. Complete fixture-generated examples

Every linked case is synthetic. The test fixture factory uses Phase 5C through 5E and then Freeze and Restore. Each file includes the complete canonical input with request context, Parent with canonical policy and result strings and all three digests, Evidence with each observation and a verification flag. The regression test compares the regenerated sample byte-for-byte as text after verifying full explanation and canonical input equality.

| File | Scenario | Score | Tier | Quality | Fingerprint prefix |
|---|---|---:|---|---|---|
| [01](tests/ThreatusionProj.Tests/Phase5F1C/synthetic-01.json) | Three providers | 74 | urgent | supported | 782A95486B |
| [02](tests/ThreatusionProj.Tests/Phase5F1C/synthetic-02.json) | Unknown KEV | 74 | standard | supported | D40DFD504F |
| [03](tests/ThreatusionProj.Tests/Phase5F1C/synthetic-03.json) | KEV only | null | urgent | review | F8DC2A0E3D |
| [04](tests/ThreatusionProj.Tests/Phase5F1C/synthetic-04.json) | KEV only, override disabled | null | insufficient | review | AACC73AC16 |
| [05](tests/ThreatusionProj.Tests/Phase5F1C/synthetic-05.json) | Zero signals | 0 | standard | supported | 9DE336A525 |
| [06](tests/ThreatusionProj.Tests/Phase5F1C/synthetic-06.json) | Conflicting EPSS | null | insufficient | insufficient | 756FF0C96B |
| [07](tests/ThreatusionProj.Tests/Phase5F1C/synthetic-07.json) | Mismatch | null | insufficient | insufficient | EFD18B45B3 |
| [08](tests/ThreatusionProj.Tests/Phase5F1C/synthetic-08.json) | Missing original | null | insufficient | insufficient | 7500B640C4 |
| [09](tests/ThreatusionProj.Tests/Phase5F1C/synthetic-09.json) | Malformed original | null | insufficient | insufficient | F5FFFEC899 |
| [10](tests/ThreatusionProj.Tests/Phase5F1C/synthetic-10.json) | Historical reconstruction | 74 | urgent | review | D18E9BB157 |
| [11](tests/ThreatusionProj.Tests/Phase5F1C/synthetic-11.json) | Equal weights | 75 | urgent | supported | A528B3BE7A |
| [12](tests/ThreatusionProj.Tests/Phase5F1C/synthetic-12.json) | Cutoff plus one microsecond | 74 | urgent | supported | F6C37CD87D |
| [13](tests/ThreatusionProj.Tests/Phase5F1C/synthetic-13.json) | NVD only | null | insufficient | insufficient | 91DF55A6DE |
| [14](tests/ThreatusionProj.Tests/Phase5F1C/synthetic-14.json) | EPSS only | null | insufficient | insufficient | 3FDC6BC567 |
| [15](tests/ThreatusionProj.Tests/Phase5F1C/synthetic-15.json) | Stale EPSS | null | insufficient | insufficient | 59F43B8153 |
| [16](tests/ThreatusionProj.Tests/Phase5F1C/synthetic-16.json) | Disputed KEV dates | null | urgent | review | 4257DC9F2A |
| [17](tests/ThreatusionProj.Tests/Phase5F1C/synthetic-17.json) | Conflicting CVSS | null | insufficient | insufficient | F03311492F |
| [18](tests/ThreatusionProj.Tests/Phase5F1C/synthetic-18.json) | EPSS representation mismatch | null | insufficient | insufficient | A1C995FB30 |

Cases 01 and 12 isolate the cutoff. Reversed candidates and a future-only record reproduce 01. Case 09 preserves both trailing spaces after `bad digest`. Mutating stored rendered text fails verification.

## 24. Automated test inventory

FusionAssessmentIdentityTests adds 42 cases covering 18 complete examples, independent golden values, exact timestamps and column projection, ordered arrays and maps, decimal precision and negative zero, Unicode and escaping, invalid JSON, culture, order, alternate records, policy registration, domains and version sensitivity, integrity preservation, malformed inputs, eligibility, cancellation, graph consistency and corruption. Existing tests continue to cover Option B unavailable digests, upstream algorithms, migration metadata and Swagger. Sensitivity tests edit canonical content to exercise version changes without registering fictional policies.

## 25. Build and regression results

Offline Release commands used existing restored assets.

```powershell
dotnet build ThreatusionProj.csproj -c Release --no-restore -p:DebugType=None -p:UseAppHost=false
dotnet build tests/ThreatusionProj.Tests/ThreatusionProj.Tests.csproj -c Release --no-restore -p:DebugType=None -p:UseAppHost=false
dotnet test tests/ThreatusionProj.Tests/ThreatusionProj.Tests.csproj -c Release --no-build --no-restore
```

Both builds succeeded with zero warnings and zero errors each. The newly compiled suite ran 309 tests, 307 passed, zero failed and two skipped. The increase over 265 passing tests is 42. PostgresNormalizationTests.FailureAfterSaveRollsBackSnapshot and ConcurrentCommitsAndReplay remained skipped. Offline Swagger assertions counted 28 operations. FusionModelTests compared the relational snapshot and design model with zero pending differences. No migration was generated.

## 26. Future transaction ownership design

IFusionEvidenceReader.ReadAsync currently uses FusionEvidenceReader's execution strategy and its own repeatable-read transaction around LoadAsync for relational reads. It commits before returning. Do not wrap that public call in another transaction. A future approved refactor should share the scoped load implementation through an explicitly transaction-aware path, retaining standalone read ownership for previews.

Capture the cutoff once and resolve the registered policy before retrying. Run one execution strategy around the full operation with one context and consistent transaction per attempt. Read evidence, prepare, score, explain, canonicalize and validate. Supply generation metadata and save parent and all children atomically. Roll back and dispose failed attempts. For a confirmed IX_FusionAssessments_Fingerprint uniqueness race, use a fresh scope and transaction to load and verify the winner. Compare full canonical policy and inputs plus result digests before reusing it. Divergent inputs or results are integrity incidents. Preserve cutoff across retries and never update historical records. Restrict UPDATE and DELETE privileges, review cascade paths and consider audited database enforcement. Detached data alone provides no append-only guarantee.

## 27. Future API and authorization prerequisites

Program and WebApi registration do not establish production assessment authorization. Keep routes unmapped until authentication, deny-by-default authorization, scope checks and auditing are verified. Separate preview, creation, summary access and sensitive evidence detail privileges.

| Proposed route | Purpose |
|---|---|
| POST /api/fusion/{cveId}/preview | Authorized nonpersistent evaluation |
| POST /api/fusion/{cveId}/assessments | Authorized atomic creation |
| GET /api/fusion/{cveId}/assessments/latest | Latest permitted summary within explicit mode and policy |
| GET /api/fusion/{cveId}/assessments | Bounded cursor pages of summaries ordered by cutoff, generation and ID |
| GET /api/fusion/{cveId}/assessments/{id} | Verify CVE ownership and detail permission before returning verified history |

Enforce a server-side page cap. Keep complete evidence graphs out of list responses.

## 28. Scientific and technical limitations

Canonicalization supports reproducibility of recorded representations. Fingerprints and hashes do not authenticate publishers or establish predictive accuracy. Actors able to replace both content and digests can rewrite history. Frozen retrieval preserves recorded decisions. Historical algorithm reruns require archived engines, parsers, settings and source context. Retrieval is an imperfect proxy for historical knowledge. Weights remain experimental and scientific evaluation is pending.

## 29. Remaining technical debt

Verify PostgreSQL jsonb round trips, timestamp binding, live constraint rejection, transaction rollback, concurrency, failure recovery, retention privileges and append-only enforcement separately. Benchmark maximum graphs and preserve version-specific readers as algorithms evolve. Independent digest checks do not independently validate the scientific model.

## 30. Readiness assessment for Phase 5F.2

The independent review approved Phase 5F.1C for continued development. Phase 5F.2 has not begun and requires explicit instruction. Transaction ownership, deployment verification and authorization remain future work.

## 31. Scope compliance statement

No live database, SQL or provider calls, assessment writes, migrations, mapping or snapshot changes, new packages, repository implementation, orchestration, commands, queries, public routes or request keys. Selection, integrity classification, scoring, quality, queue ordering, explanation, ingestion and normalization are unchanged. No commit or push. Phase 5F.2 has not begun.
