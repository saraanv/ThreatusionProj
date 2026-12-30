# Phase 5F.1 — Canonical serialization and assessment identity

## Deployment and structural verification

**Phase 5F.1A and Phase 5F.1B are completed and approved. Phase 5F.1C has been independently reviewed and approved for continued development.** Phase 5F.2 has not begun and requires separate explicit instruction.

The [independent review record](Phase5F1C-CanonicalSerializationAndHashing.md#independent-review-and-approval-record) covers all 18 synthetic fixtures inspected outside the C# implementation. Python verification passed 18/18 comparisons each for PolicyHash, Fingerprint and ResultHash, totaling 54/54 SHA-256 comparisons. All 54 canonical documents matched independent compact, sorted JSON serialization. Evidence ownership and candidate correspondence passed for all 18 fixtures. Frozen result references matched the parent fingerprint and policy hash. Fixtures 01 and 12 retained a score of 74 while a one-microsecond cutoff change produced different fingerprints.

The previously reported C# Release run recorded 309 tests, 307 passed, zero failed and two skipped, including 42 new passes. Both builds succeeded with zero warnings and errors. Swagger remained at 28 operations with zero pending relational model changes. The independent review did not rerun the full C# suite or live PostgreSQL integration tests. Live JSONB round trips, transaction recovery, concurrent persistence, append-only enforcement and maximum-size performance remain unverified.

The user successfully applied `20261230164052_AmendFusionEvidenceIntegrity` to Supabase and manually verified the following post-deployment state.

| Check | User-verified result |
|---|---|
| Total tables, including EF migration history | 22 |
| Applied migrations | 5 |
| Integrity migration recorded as applied | Yes |
| New columns on FusionAssessmentEvidence | 3 — OriginalPayloadHash, ComputedPayloadHash, IntegrityStatus |
| Former FusionAssessmentEvidence.PayloadHash column | Absent |
| Explicit CHECK constraints on FusionAssessments | 14 |
| Explicit CHECK constraints on FusionAssessmentEvidence | 8 |
| Total explicit fusion CHECK constraints | 22 |
| FusionAssessments rows | 0 |
| FusionAssessmentEvidence rows | 0 |

The initial `information_schema` query returned 44 entries because it included NOT NULL constraints. The follow-up `pg_constraint` query filtered by `contype = 'c'` confirmed 22 explicit CHECK constraints.

This verification covers the deployed structure and row counts only. Live constraint rejection, rollback, concurrent locking and transactional failure scenarios remain untested. The historical reports below describe the earlier offline work and approval stages. Their deployment status is superseded by this update.

The deployed Option B amendment resolves the original evidence hash schema blocker. Phase 5F.1C preserves both hash values and the recorded integrity classification. Its Release run passed 307 of 309 tests with two live tests skipped. Independent Python verification covered 54 digest comparisons across 18 synthetic fixtures. The earlier review and proposals below are preserved as history.

---

## Historical decision — offline amendment reviewed in Phase 5F.1A

Option B and the locked empty-child-table guards in both migration directions were explicitly approved for offline work. Migration 20261230164052_AmendFusionEvidenceIntegrity was generated and inspected, not applied. Each direction obtains ACCESS EXCLUSIVE before testing emptiness in the migration transaction, refuses active row filtering and raises on any child row. This prevents unsupported historical classification and loss of computed provenance on downgrade. The lock blocks concurrent access until completion. Preserve the transaction boundaries, verify the intended predecessor and complete visibility, and obtain separate deployment approval before any live operation. A populated table requires a separate historical-data decision. See Phase5F1A-EvidenceIntegrityPersistenceAmendment.md for both scripts and offline results. Phase 5F.1 is still incomplete.

## Historical Phase 5F.1A approval update (superseded)

Option B is approved. The original review below records the historical rationale. The approved names are OriginalPayloadHash, ComputedPayloadHash and IntegrityStatus. The original is nullable lossless text. The computed digest may be null only when genuinely unavailable and consistent with the status. Phase 5C currently always computes it. This supersedes the earlier naming and unconditional computed-hash requirement. Approval covers only the narrowly scoped amendment and offline verification. Historical-row handling requires a separate decision documented in Phase5F1A-EvidenceIntegrityPersistenceAmendment.md. Phase 5F.1 remains incomplete.

**Decision required before implementation.** The committed schema cannot faithfully represent every candidate retained by the approved pipeline. Recommend option B, a versioned contract with separate original hash, computed digest and integrity status. This review is the gate deliverable. No schema change or implementation is authorized by this document.

## 1. Evidence for the blocker

Reviewed the local tree at commit `d63718d` against the Phase 5A–5E documents and final amendments. The deployed migration identifier is user-supplied. No live database was inspected.

| Local evidence | Consequence |
|---|---|
| `Migrations/PostgreSql/20261226193952_InitialPostgreSql.cs` lines 126 and 162–165, `Data/ThreatFusionDbContext.cs`, `Entities/SourceRecord.cs` | SourceRecords.PayloadHash is required char(64). Uniqueness covers provider, external ID and hash. There is no uppercase hexadecimal format check or payload equality check on that column in the committed chain. |
| `Infrastructure/Repositories/FusionEvidenceReader.cs` and `Application/Fusion/FusionContracts.cs` | The reader projects the stored field. EvidenceCandidate and CandidateDecision allow a nullable original. CandidateDecision also carries ComputedHash and Integrity. |
| `Application/Fusion/FusionExtractor.cs` lines 16–27 | SHA-256 covers the exact UTF-8 payload before JSON parsing. Null and empty are Missing. Wrong length or characters are Malformed. A validly formatted unequal digest is Mismatch. Failed candidates return early with a reason and remain in scope. |
| `FusionPreparer.cs`, `ScoringInput.cs`, `EvidenceQualityEvaluator.cs`, `ExplanationInput.cs`, `FusionConflictAnalyzer.cs`, `FusionExplanationBuilder.cs` under Application/Fusion | Exclusion prevents signal use but retains the evidence trace, integrity findings and review context. A valid decision can contain a failed candidate alongside eligible signals. |
| `Migrations/PostgreSql/20261229190409_AddFusionPersistence.cs` lines 63, 68, 77 and 86, its designer and `ThreatFusionDbContextModelSnapshot.cs` | The child requires char(64) NOT NULL and CK_FusionAssessmentEvidence_PayloadHash checks `^[0-9A-F]{64}$` under C collation. Observation must be a JSON object. The composite key and restrictive FK identify one child per assessment and existing SourceRecord. |
| `Entities/FusionAssessmentEvidence.cs` and `Data/Configurations/FusionAssessmentEvidenceConfiguration.cs` lines 21–22 and 33 | The non-null CLR property and required mapping agree with the migration. Adding JSON cannot remove the relational requirement. |
| `tests/ThreatusionProj.Tests/FusionExplanationTests.cs` lines 59 and 180–193, FusionPreparationTests, FusionScoringTests and FusionModelTests | Existing fixtures cover invalid states, including null, malformed and syntactically valid mismatch. Model tests expect the stricter child check. These are deliberate contract states. |

### Representability matrix

| Original observed by the pipeline | Source table under committed schema | Current child | Required preservation |
|---|---|---|---|
| Valid matching digest | Possible | Fits | Original and computed values plus Valid |
| 64 uppercase hex digits, unequal to computed digest | Possible | Fits original | Preserve both different values and Mismatch. Never substitute the computed digest. |
| 64 lowercase hex digits containing letters, or non-hex text | Possible | Rejected | Exact observed string, computed digest and Malformed |
| Empty or short text | Fixed-width padding can change the representation | Rejected as missing or malformed | Preserve exactly what the reader delivered, including spaces. Classify using the existing extractor. |
| SQL NULL | Excluded by current NOT NULL | Rejected | Pure, legacy or damaged-input contracts still admit null. Preserve null separately from empty. |
| More than 64 significant characters | Outside source column capacity | Cannot fit faithfully | Possible in detached inputs. Never truncate. |

A single source value of 64 lowercase ASCII letters a is enough to demonstrate the incompatibility without relying on nulls, padding, database corruption or a synthetic-only case. The original value satisfies the source column type and fails the child check. This is a schema-level counterexample, not a claim about live rows. Normal ingestion writes uppercase digests.

Fixed-width source storage also means a later projection cannot reconstruct characters lost before the reader saw the value. The fidelity boundary is the string actually supplied to Phase 5C. A synthetic ID still requires a real matching SourceRecord before any future relational insert.

## 2. Options

### A. Narrow amendment to the original field

Change the child PayloadHash to nullable text, retaining its original-value meaning. Replace its unconditional format check with a conditional check keyed by a required explicit IntegrityStatus. Require a versioned Observation object with a separately named computed digest. Validate the JSON key, type, format and consistency explicitly. Leave SourceRecords unchanged.

This preserves malformed originals with limited column changes. It distributes the integrity invariant across a column and JSON. Missing keys and SQL UNKNOWN need explicit rejection. A future query or migration must know the observation schema to compare both values.

### B. Versioned dual-digest contract — recommended

Amend only FusionAssessmentEvidence. Retain the existing PayloadHash name as nullable text meaning original stored value, mapped to an unambiguous OriginalStoredHash in the detached contract. Add ComputedPayloadHash as required uppercase hexadecimal text of exactly 64 characters and IntegrityStatus as a required bounded value. Bind these fields to a versioned observation schema and canonical input definition. Leave source evidence, parent identity fields, child keys, FK behavior and the two-table design unchanged.

| Status | Original stored value | Computed digest |
|---|---|---|
| valid | Exactly 64 uppercase hexadecimal characters | Required and equal |
| mismatch | Exactly 64 uppercase hexadecimal characters | Required and different |
| missing | Null or empty, retained distinctly | Required |
| malformed | Nonempty and fails the format predicate | Required |

Phase 5C computes a digest even on early integrity failure. Reject an unavailable or malformed computed digest as an unsupported projection under this proposed version. Never derive it from reserialized JSON. Use exhaustive, null-safe checks with explicit null branches, exact text comparisons and a non-null status allowlist. Never trim, uppercase or coalesce the original for storage. Validate lossless Unicode and reject unsupported characters such as U+0000 explicitly. No new source constraint, sentinel, third table or repair is proposed.

The future canonical input must bind original, computed and status independently for every retained candidate, including exclusions. Store the triple once on the child. Observation can reference these fields by contract and retain metric alternatives, reasons, provenance and issue references. Reassemble from frozen children and the parent without mutable joins. Keep missing providers childless. Preserve the separate operational and experimental scores and override-independent quality. Neither hash proves publisher authenticity.

This option makes integrity failures directly auditable and avoids systematically dropping cases with impaired provenance from historical studies. It costs two explicit fields, coordinated mapping and constraint changes, and a reviewed migration plan. It is the strongest scientific choice because later analyses can distinguish unavailable originals, invalid encodings and actual content disagreements.

### C. Reject unrepresentable creations and retain preview

Keep the current schema. Allow validly formatted mismatch originals with the computed digest and status separately recorded in versioned Observation. For any missing or malformed original reject the **entire** persistence attempt before writing, identify all offending record IDs and reasons, and retain read-only preview. Never save a parent with only a subset of candidates.

This avoids a migration but intentionally limits historical coverage. One damaged alternative blocks an otherwise valid assessment. Persisted cohorts could underrepresent integrity failures and overstate evidence quality. A preview cannot provide durable replay. The existing minimum of one retained in-scope record for creation remains independent of this issue. Choosing C requires explicit acceptance of reduced persistence coverage.

## 3. Approval and verification plan

Approve B as a contract decision and separately authorize any mapping and migration work before it begins. The original Phase 5F.1 restrictions remain in force. No assumption is made that the deployed tables are still empty. Before future enforcement, establish whether historical children exist in an authorized environment. Existing records must have independently trustworthy frozen digest/status data or a separately reviewed legacy treatment. Do not infer Valid from syntax, copy an original into a computed field or silently backfill from mutable source content.

After approval, test all four states, null versus empty, padding, lowercase, overlength and unsupported text, legitimate mismatch retention, one-to-one candidate coverage and complete round-trip reconstruction. Verify that changing any integrity component affects input identity. Include isolated PostgreSQL checks for fixed-width reads, null semantics and conditional constraints in a later authorized phase. No such tests ran here.

## 4. Stop record

Only this document was added. No production code, tests, mappings, migrations, snapshots, credentials, provider calls, database operations or repository history were changed. Canonical bytes, hashes, projections, examples, builds and regression checks are deferred at the mandatory gate. The reported baseline was not rerun. Phase 5F.2 has not begun.
