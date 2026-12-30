# Phase 5F.1A — Evidence integrity persistence amendment

## Deployment and structural verification

**Phase 5F.1A and Phase 5F.1B are completed and approved. Phase 5F.1C remains pending.** Canonical serialization has not begun.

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

---

## 1. Executive summary of the historical offline implementation

Option B and both locked empty-table preconditions are approved for offline implementation. One amendment, `20261230164052_AmendFusionEvidenceIntegrity`, follows `20261229190409_AddFusionPersistence`. Both directions were generated and reviewed offline. Neither was applied. Separate deployment approval remains required.

## 2. Original compatibility blocker

An original digest can be missing, malformed or syntactically valid but unequal to the computed digest. The previous required uppercase SHA-256 child field rejected the first two cases. Silently replacing the original or omitting an excluded record would break provenance.

## 3. SourceRecords constraints

The initial PostgreSQL migration and ThreatFusionDbContext retain required char(64) with uniqueness on provider, external ID and hash. No source digest check was added. SQL NULL is excluded there. PostgreSQL pads short char values with spaces and conversion to text can strip trailing spaces. The historical original means exactly the string delivered to Phase 5C, not an inferred value before storage. Detached inputs can also represent null and overlength values. The amendment never converts a populated child column.

## 4. Phase 5C semantics

FusionExtractor computes uppercase SHA-256 over the exact UTF-8 payload before parsing. Null and empty map to Missing. A nonempty value of incorrect length or containing anything outside ASCII 0–9 and A–F maps to Malformed. This includes whitespace and lowercase letters. Valid syntax followed by unequal comparison gives Mismatch. Equality gives Valid. The original, computed digest and existing Integrity enum are separate in CandidateDecision.

## 5. Approved Option B

One child retains all three facts. ComputedPayloadHash is nullable for genuinely unavailable computation. Phase 5C always supplies it today. No caller should discard an available digest. A missing computation cannot support valid or mismatch. No new integrity states were added.

## 6. Old and new schema

| Old | New | Change |
|---|---|---|
| PayloadHash char(64) required | OriginalPayloadHash text nullable | Rename and alter, preserve exact observed text |
| None | ComputedPayloadHash text nullable | Independent verified format when supplied |
| None | IntegrityStatus varchar(16) required | Explicit lower-case comparison status, no default |
| One hash check | Three integrity checks | Net two more checks, 22 across both fusion tables |

## 7. Entity changes

FusionAssessmentEvidence has two nullable init-only string hash properties and one required string status. The entity keeps the project's string persistence convention. EvidenceIntegrityPersistence.Validate takes the upstream Integrity enum, validates the triple and returns its stable lowercase representation. It rejects unsupported enum values, malformed computed values, contradictory comparisons and original strings containing NUL or unpaired surrogates. It never derives or repairs a hash. Future writers must invoke the helper. No writer or SaveChanges hook is introduced.

## 8. EF configuration

Explicit property mappings and named checks are in FusionAssessmentEvidenceConfiguration. Existing assembly discovery applies the mapping. The multi-line check uses LF internally to avoid platform-dependent snapshot changes. The old check is removed only by the new migration. EF initially scaffolded a drop/add and empty default. Review replaced them with explicit rename/alter operations and no default before generating either script.

## 9. Types and nullability

Nullable text avoids fixed-width padding and length coercion for both hash fields. The computed value, if present, is limited by a format check. Original text has no application truncation. PostgreSQL text cannot store U+0000. Reject unsupported input explicitly. Stable status vocabulary fits varchar(16) NOT NULL.

## 10. Exact checks

The three ADD CONSTRAINT statements in section 14 are the exact PostgreSQL expressions. The computed check allows SQL NULL or exactly 64 uppercase ASCII hex characters under C collation. The status allowlist and exhaustive CASE use C collation. The valid branch requires two non-null equal strings, so the computed format rule also establishes original syntax. Mismatch checks original syntax independently. Explicit IS NULL and IS NOT NULL branches avoid an accidental CHECK pass through SQL UNKNOWN.

## 11. Integrity truth table

| Status | Original | Computed |
|---|---|---|
| valid | Canonical digest | Required, identical |
| mismatch | Canonical digest | Required, canonical and different |
| missing | Null or exactly empty, retained distinctly | Canonical digest or genuinely unavailable |
| malformed | Nonempty and fails canonical syntax | Canonical digest or genuinely unavailable |

## 12. Compatibility boundary

All four current Phase 5C outcomes fit the new child representation for PostgreSQL-representable strings. Invalid hash syntax is evidence, not a reason to discard a candidate. The database checks the stored relationship but cannot establish whether a digest was genuinely unavailable, computed from the proper bytes or provided by a trustworthy publisher. An actual source row is still required by the existing FK.

## 13. Historical rows and transaction safety

The old Observation constraint permits an empty object. No historical writer contract guarantees a trustworthy computation or its timestamp. A syntactically valid original could have matched or mismatched. Rechecking mutable source bytes would not prove historical integrity. No historical backfill is attempted.

In both directions the first migration operation is non-suppressed SQL. ACCESS EXCLUSIVE precedes the emptiness query and persists through transaction completion. An additional fail-closed row_security_active check rejects incomplete visibility under the executing role without changing permissions. An existing row raises an exception. PostgreSQL transaction failure prevents subsequent DDL and history changes from committing. No cleanup, retry that bypasses the guard, or deletion is authorized. The live row count remains unknown.

## 14. Forward SQL

Generated from the predecessor to the amendment using the existing EF 8.0.11 tool with isolated configuration, dummy connection settings and Release binaries. Host discovery reported that secrets.json was absent in the isolated directory and continued through the design-time factory. The script at bin/AmendFusionEvidenceIntegrity.Up.sql contains only the guard, child integrity DDL and EF history insertion.

```sql
START TRANSACTION;

LOCK TABLE "FusionAssessmentEvidence" IN ACCESS EXCLUSIVE MODE;
DO $integrity_guard$
BEGIN
    IF row_security_active('"FusionAssessmentEvidence"'::regclass) THEN
        RAISE EXCEPTION 'Cannot verify FusionAssessmentEvidence emptiness with active row security.';
    END IF;
    IF EXISTS (SELECT 1 FROM "FusionAssessmentEvidence") THEN
        RAISE EXCEPTION 'AmendFusionEvidenceIntegrity requires an empty FusionAssessmentEvidence table in both directions. Preserve all rows and request historical-data review.';
    END IF;
END;
$integrity_guard$;

ALTER TABLE "FusionAssessmentEvidence" DROP CONSTRAINT "CK_FusionAssessmentEvidence_PayloadHash";

ALTER TABLE "FusionAssessmentEvidence" RENAME COLUMN "PayloadHash" TO "OriginalPayloadHash";

ALTER TABLE "FusionAssessmentEvidence" ALTER COLUMN "OriginalPayloadHash" TYPE text;
ALTER TABLE "FusionAssessmentEvidence" ALTER COLUMN "OriginalPayloadHash" DROP NOT NULL;

ALTER TABLE "FusionAssessmentEvidence" ADD "ComputedPayloadHash" text;

ALTER TABLE "FusionAssessmentEvidence" ADD "IntegrityStatus" character varying(16) NOT NULL;

ALTER TABLE "FusionAssessmentEvidence" ADD CONSTRAINT "CK_FusionAssessmentEvidence_ComputedPayloadHash" CHECK ("ComputedPayloadHash" IS NULL OR "ComputedPayloadHash" COLLATE "C" ~ '^[0-9A-F]{64}$');

ALTER TABLE "FusionAssessmentEvidence" ADD CONSTRAINT "CK_FusionAssessmentEvidence_IntegrityConsistency" CHECK (CASE "IntegrityStatus" COLLATE "C"
    WHEN 'missing' THEN "OriginalPayloadHash" IS NULL OR "OriginalPayloadHash" COLLATE "C" = ''
    WHEN 'malformed' THEN "OriginalPayloadHash" IS NOT NULL AND "OriginalPayloadHash" COLLATE "C" <> '' AND "OriginalPayloadHash" COLLATE "C" !~ '^[0-9A-F]{64}$'
    WHEN 'valid' THEN "OriginalPayloadHash" IS NOT NULL AND "ComputedPayloadHash" IS NOT NULL AND "OriginalPayloadHash" COLLATE "C" = "ComputedPayloadHash"
    WHEN 'mismatch' THEN "OriginalPayloadHash" IS NOT NULL AND "OriginalPayloadHash" COLLATE "C" ~ '^[0-9A-F]{64}$' AND "ComputedPayloadHash" IS NOT NULL AND "OriginalPayloadHash" COLLATE "C" <> "ComputedPayloadHash"
    ELSE FALSE
END);

ALTER TABLE "FusionAssessmentEvidence" ADD CONSTRAINT "CK_FusionAssessmentEvidence_IntegrityStatus" CHECK ("IntegrityStatus" COLLATE "C" IN ('valid', 'missing', 'malformed', 'mismatch'));

INSERT INTO "__EFMigrationsHistory" ("MigrationId", "ProductVersion")
VALUES ('20261230164052_AmendFusionEvidenceIntegrity', '8.0.11');

COMMIT;
```

## 15. Downgrade and limitations

The old schema cannot retain computed digest and status even when the original is valid. Down therefore requires an empty child table too. The only removed columns are the two introduced above. The only DELETE targets the specific EF history entry. No application rows are deleted. The reviewed bin/AmendFusionEvidenceIntegrity.Down.sql follows.

```sql
START TRANSACTION;

LOCK TABLE "FusionAssessmentEvidence" IN ACCESS EXCLUSIVE MODE;
DO $integrity_guard$
BEGIN
    IF row_security_active('"FusionAssessmentEvidence"'::regclass) THEN
        RAISE EXCEPTION 'Cannot verify FusionAssessmentEvidence emptiness with active row security.';
    END IF;
    IF EXISTS (SELECT 1 FROM "FusionAssessmentEvidence") THEN
        RAISE EXCEPTION 'AmendFusionEvidenceIntegrity requires an empty FusionAssessmentEvidence table in both directions. Preserve all rows and request historical-data review.';
    END IF;
END;
$integrity_guard$;

ALTER TABLE "FusionAssessmentEvidence" DROP CONSTRAINT "CK_FusionAssessmentEvidence_ComputedPayloadHash";

ALTER TABLE "FusionAssessmentEvidence" DROP CONSTRAINT "CK_FusionAssessmentEvidence_IntegrityConsistency";

ALTER TABLE "FusionAssessmentEvidence" DROP CONSTRAINT "CK_FusionAssessmentEvidence_IntegrityStatus";

ALTER TABLE "FusionAssessmentEvidence" DROP COLUMN "ComputedPayloadHash";

ALTER TABLE "FusionAssessmentEvidence" DROP COLUMN "IntegrityStatus";

ALTER TABLE "FusionAssessmentEvidence" ALTER COLUMN "OriginalPayloadHash" TYPE char(64);
ALTER TABLE "FusionAssessmentEvidence" ALTER COLUMN "OriginalPayloadHash" SET NOT NULL;

ALTER TABLE "FusionAssessmentEvidence" RENAME COLUMN "OriginalPayloadHash" TO "PayloadHash";

ALTER TABLE "FusionAssessmentEvidence" ADD CONSTRAINT "CK_FusionAssessmentEvidence_PayloadHash" CHECK ("PayloadHash" COLLATE "C" ~ '^[0-9A-F]{64}$');

DELETE FROM "__EFMigrationsHistory"
WHERE "MigrationId" = '20261230164052_AmendFusionEvidenceIntegrity';

COMMIT;
```

## 16. Test inventory

| Test | Cases | Verification |
|---|---:|---|
| FusionIntegrityPersistenceTests.PreservesPhase5CValues | 8 | Actual synthetic preparation for null, empty, spaces, malformed with trailing space, lowercase, overlength, valid and mismatch. Check exact original and computed text and status. |
| UnavailableDigestAndInconsistentComparisons | 1 | Allowed unavailable digest states and 13 invalid combinations including unsupported status and NUL |
| GuardIsFirstAndTransactional | 2 | EF Up and Down operation scope, no suppressed guard, rename direction, generated SQL lock and exception order, transaction and history boundaries, forbidden operations and downgrade columns |
| Existing FusionModelTests | Existing cases | Updated expected child columns, nullability and exact predicates. Retained snapshot equality, original migration scope, identity, FK restrictions, composite ownership, index order, other checks and unlinked evidence cases. |

## 17. Build and regression results

Both ThreatusionProj.csproj and tests/ThreatusionProj.Tests/ThreatusionProj.Tests.csproj were explicitly built in Release with --no-restore -p:DebugType=None -p:UseAppHost=false. Each build succeeded with zero warnings and errors. The full newly compiled Release suite ran with --no-build --no-restore and the isolated PostgreSQL opt-in disabled.

| Total | Passed | Failed | Skipped | Added | Swagger operations | Pending model differences |
|---:|---:|---:|---:|---:|---:|---:|
| 267 | 265 | 0 | 2 | 11 | 28 | 0 |

Existing test-host Swagger assertions and snapshot comparison passed. PostgresNormalizationTests.FailureAfterSaveRollsBackSnapshot and ConcurrentCommitsAndReplay remained skipped. Pure checks, metadata and generated SQL inspection do not establish live execution.

## 18. Files created and modified

- Updated Entities/FusionAssessmentEvidence.cs, Data/Configurations/FusionAssessmentEvidenceConfiguration.cs and tests/ThreatusionProj.Tests/FusionModelTests.cs.
- Added Application/Fusion/EvidenceIntegrityPersistence.cs and tests/ThreatusionProj.Tests/FusionIntegrityPersistenceTests.cs.
- Added Migrations/PostgreSql/20261230164052_AmendFusionEvidenceIntegrity.cs and its .Designer.cs companion. Updated Migrations/PostgreSql/ThreatFusionDbContextModelSnapshot.cs.
- Generated bin/AmendFusionEvidenceIntegrity.Up.sql and bin/AmendFusionEvidenceIntegrity.Down.sql. The report retains both because build output is disposable.
- Updated this report and Phase5F1-CanonicalSerializationAndAssessmentIdentity.md.

## 19. Unchanged schema

No parent table, SourceRecords, historical migration or unrelated mapping change. Both primary keys, restrictive FKs, ownership, all indexes including unique fingerprint, effective-time exclusivity, JSON checks, tier, quality and score checks remain. No additional table or request key.

## 20. Remaining PostgreSQL verification

An isolated PostgreSQL exercise must verify success on empty tables, rejection for populated tables and restricted visibility, unchanged history and data after failure, concurrent insert blocking, lock duration, fixed-width source reads, exact text round trips and invalid triple rejection. No live execution occurred.

## 21. Deployment prerequisites

Obtain separate explicit approval. Confirm target, intended search path, exact predecessor, backup and maintenance window. ACCESS EXCLUSIVE can wait behind existing sessions and blocks ordinary reads and writes while held. Use an authorized deployment role with complete visibility. Run the approved direction in its intact transaction under normal read-committed deployment conditions with no pre-existing stale snapshot. Never split the guard from DDL, suppress transactions or resume after an exception. Roll back failed sessions. If evidence exists, preserve it and request separate historical-data review. Do not empty the table to force deployment.

## 22. Scope compliance

Offline amendment and verification only. No database connection, migration application, live SQL execution, secrets inspection, provider requests, grant changes, historical data deletion, package changes, upstream behavior changes, API work, canonical serialization, assessment persistence, commit or push. Phase 5F.1 remains incomplete and 5F.2 has not begun.

## Historical pre-approval review (superseded by sections 1–22)

Option B is approved. **No safe general backfill can be established from the existing schema.** Section 5 of the request requires a stop for approval of a migration precondition or historical-data strategy. This is the pre-implementation review. No migration has been generated or applied.

## Evidence and counterexample

The local PostgreSQL chain ends at 20261229190409_AddFusionPersistence. The migration, its designer, ThreatFusionDbContextModelSnapshot.cs, Data/Configurations/FusionAssessmentEvidenceConfiguration.cs and FusionModelTests agree on a required char(64) PayloadHash checked against uppercase hexadecimal syntax. Observation is required jsonb with only an object-root check. Neither the parent nor child constraint guarantees a verified historical comparison. The only construction of a fusion evidence entity found in tracked C# is a model test. There is no implemented historical writer contract establishing trustworthy observation keys.

For example, a row with a 64-character uppercase hexadecimal original and Observation equal to `{}` can satisfy these checks. The same stored fields are consistent with either a match or a mismatch at capture. Even if a named digest appears in an arbitrary object, the schema does not establish its origin or time. Reading today's SourceRecords payload would not prove the historical value. A null computed digest cannot make either valid or mismatch defensible. No fifth status is authorized.

## Approved field semantics, pending implementation

SourceRecords.PayloadHash remains required char(64) with provider/external-ID/hash uniqueness and no equivalent format check. Fixed-width padding can obscure original trailing spaces. The amendment preserves exactly what Phase 5C received. PostgreSQL conversion from char to text can remove trailing padding. An empty-table guard eliminates conversion of populated child values. The source table stays untouched.

Rename the child PayloadHash to OriginalPayloadHash and use nullable text without trimming, case conversion or a sentinel. Use nullable text for ComputedPayloadHash with an uppercase digest check whenever present. Use required bounded lowercase IntegrityStatus mapped from Application/Fusion/FusionContracts.cs Integrity. FusionExtractor.cs calculates uppercase SHA-256 over the original UTF-8 payload before parsing. Its current outputs always contain the computed digest. Failed observations remain in quality and explanation traces.

| Status | Original | Computed |
|---|---|---|
| valid | Exactly 64 uppercase hexadecimal characters | Same digest, required |
| mismatch | Exactly 64 uppercase hexadecimal characters | Different valid digest, required |
| missing | SQL null or exactly empty, preserved distinctly | Valid digest or genuinely unavailable |
| malformed | Non-null, nonempty and fails the format rule, including whitespace-only or lowercase letters | Valid digest or genuinely unavailable |

Future checks should use explicit null branches and exact comparisons. A database constraint cannot prove why computation was unavailable. The application must retain a computed digest whenever supplied. No status or hash may be inferred solely to pass a constraint.

## Proposed preconditions for explicit approval

**Up** — Within the migration transaction, acquire an ACCESS EXCLUSIVE lock on FusionAssessmentEvidence before checking for rows. Raise an exception if any row exists, before changing constraints or columns. Keep the lock through commit. If the table is empty, rename and alter the original field, add the two fields and replace only the affected checks. Do not use default status values, backfill, deletion or a separate unlocked preflight as a substitute.

**Down** — Apply the same locked empty-child-table guard before any reverse DDL. Even a valid-format original cannot preserve the additional computed digest and status when those fields are dropped. Reject every populated downgrade. Never delete rows to meet either precondition.

If either guard blocks, preserve the data and stop for a separate historical strategy based on independently verifiable frozen material. A maintenance window would be needed because the lock blocks concurrent access. Empty parent rows need no change. The two tables, ownership key, foreign keys, deletion restrictions, indexes and unrelated checks stay intact.

## Verification status and next decision

Only local source, tests and schema artifacts were inspected. No live database, SQL execution, credentials, data changes, production code, migration, snapshot update, builds or tests. Historical row count is unknown. After approval of the guards, generate and inspect both SQL directions offline, verify operation ordering, model metadata and Phase 5C compatibility, and run the Release regression suite. Actual PostgreSQL enforcement remains unverified. Live deployment requires separate approval. Canonical serialization and Phase 5F.2 remain deferred.
