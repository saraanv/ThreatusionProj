# Phase 3C — Controlled execution

Only local loopback requests in Development can reach the new actions. A local reverse proxy can obscure the original address. Keep the application off public networks. This guard does not authenticate callers. A local process can still write to its configured database. Verify the target and obtain approval before running against Supabase. No import integration or background worker was added.

## HTTP contracts

POST /api/normalization/evidence/{sourceRecordId} accepts a positive long. No body. Returns NormalizationResultDto with sourceRecordId, sourceCode, externalRecordId, string status, alreadyNormalized, extracted and persisted maps keyed by entity name, warnings and sanitized error. Absent count keys mean zero. 200 covers Committed, AlreadyNormalized and NoData. 400 covers nonpositive IDs. 404 covers missing records or routes outside the local gate. 409 covers Conflict and DigestCollision. 422 covers UnsupportedProvider and invalid evidence. 503 covers unconfirmed engine failures. Lookup exceptions use the existing global exception handler.

POST /api/normalization/backfill accepts optional sourceCode (trimmed uppercase provider code up to 30 characters, omit for all), afterSourceRecordId (long, default 0, nonnegative), limit (integer 1–50, default 1). Invalid bounds return 400. An unknown provider filter can return an empty page. Use canonical stored uppercase codes. An omitted or model-bound null code means all providers.

Backfill returns 200 with sourceCode, afterSourceRecordId, limit, selected, processed, committed, alreadyNormalized, noData, conflicts, digestCollisions, unsupportedProviders, failed, lastProcessedSourceRecordId, hasMoreResults, timedOut, elapsedMilliseconds, extracted, persisted and results. Individual results use the single DTO. Selected excludes the extra candidate. Processed counts returned outcomes, including failures. Committed counts snapshots. Persisted sums entity rows from confirmed commits only. Extracted includes all returned extractions. A page-level 200 does not guarantee every record succeeded.

## Manual examples

Assuming the new build is listening on localhost port 5000 in Development. Open http://localhost:5000/swagger or use PowerShell. These POST requests can write data.

```powershell
curl.exe -X POST "http://localhost:5000/api/normalization/evidence/1"
curl.exe -X POST "http://localhost:5000/api/normalization/backfill?sourceCode=NVD&afterSourceRecordId=0&limit=5"
curl.exe -X POST "http://localhost:5000/api/normalization/backfill?sourceCode=CISA_KEV&afterSourceRecordId=0&limit=1"
# Example only when the previous NVD response returned lastProcessedSourceRecordId = 17
curl.exe -X POST "http://localhost:5000/api/normalization/backfill?sourceCode=NVD&afterSourceRecordId=17&limit=5"
```

## Execution and resumption

Controller → ISender → command handler → SourceRecordRepository → existing INormalizationService. Single lookup uses GetAsync. Backfill uses one no-tracking provider-inclusive query with optional source filter, ID greater than cursor, ascending ID and Take(limit + 1). At most 51 payloads enter memory. No count query, external fetch or automatic second page. Each record runs sequentially with Phase 3B's independent execution strategy, row lock, complete comparison and Unit of Work. The 13 comparison queries remain. Wall time includes selection and processing. The 90-second linked cancellation budget is cooperative, so provider cleanup or synchronous work can extend elapsed time.

When hasMoreResults is true, keep the same filter and use the lastProcessedSourceRecordId as the next exclusive cursor. Keep the input cursor if null. On budget expiry the interrupted record is excluded. If selection times out, hasMoreResults conservatively permits retry. On client cancellation or lost response reuse the previous input cursor. An ambiguous commit can be rediscovered by idempotent replay. Completed failures advance the cursor. Save their IDs and retry individually after resolving the cause. NoData has no durable marker. No server-side cursor is stored.

## Read-only checks

Replace 1 with the source record ID. A count of zero can be legitimate. Compare stored totals with extracted counts on an exact replay. Historical separation can be checked by running for multiple IDs with the same external identifier.

```sql
SELECT e."Id", s."Code", e."ExternalRecordId", e."VulnerabilityId", e."RetrievedAtUtc",
       (SELECT count(*) FROM "VulnerabilityCvssMetrics" t0 WHERE t0."SourceRecordId" = e."Id") AS "CvssMetric",
       (SELECT count(*) FROM "VulnerabilityWeaknesses" t0 WHERE t0."SourceRecordId" = e."Id") AS "Weakness",
       (SELECT count(*) FROM "VulnerabilityReferences" t0 WHERE t0."SourceRecordId" = e."Id") AS "Reference",
       (SELECT count(*) FROM "VulnerabilityReferenceTags" t0 WHERE t0."ReferenceId" IN (SELECT t1."Id" FROM "VulnerabilityReferences" t1 WHERE t1."SourceRecordId" = e."Id")) AS "ReferenceTag",
       (SELECT count(*) FROM "VulnerabilityConfigurations" t0 WHERE t0."SourceRecordId" = e."Id") AS "Configuration",
       (SELECT count(*) FROM "VulnerabilityConfigurationNodes" t0 WHERE t0."ConfigurationId" IN (SELECT t1."Id" FROM "VulnerabilityConfigurations" t1 WHERE t1."SourceRecordId" = e."Id")) AS "ConfigurationNode",
       (SELECT count(*) FROM "VulnerabilityCpeMatches" t0 WHERE t0."ConfigurationNodeId" IN (SELECT t1."Id" FROM "VulnerabilityConfigurationNodes" t1 WHERE t1."ConfigurationId" IN (SELECT t2."Id" FROM "VulnerabilityConfigurations" t2 WHERE t2."SourceRecordId" = e."Id"))) AS "CpeMatch",
       (SELECT count(*) FROM "VulnerabilityAffectedProducts" t0 WHERE t0."SourceRecordId" = e."Id") AS "AffectedProduct",
       (SELECT count(*) FROM "VulnerabilityAffectedVersions" t0 WHERE t0."AffectedProductId" IN (SELECT t1."Id" FROM "VulnerabilityAffectedProducts" t1 WHERE t1."SourceRecordId" = e."Id")) AS "AffectedVersion",
       (SELECT count(*) FROM "VulnerabilityAffectedVersionChanges" t0 WHERE t0."AffectedVersionId" IN (SELECT t1."Id" FROM "VulnerabilityAffectedVersions" t1 WHERE t1."AffectedProductId" IN (SELECT t2."Id" FROM "VulnerabilityAffectedProducts" t2 WHERE t2."SourceRecordId" = e."Id"))) AS "AffectedVersionChange",
       (SELECT count(*) FROM "VulnerabilitySnapshotMetadata" t0 WHERE t0."SourceRecordId" = e."Id") AS "SnapshotMetadata",
       (SELECT count(*) FROM "VulnerabilityCveTags" t0 WHERE t0."SourceRecordId" = e."Id") AS "CveTag",
       (SELECT count(*) FROM "VulnerabilitySsvcAssessments" t0 WHERE t0."SourceRecordId" = e."Id") AS "SsvcAssessment"
FROM "SourceRecords" e
JOIN "ThreatSources" s ON s."Id" = e."ThreatSourceId"
WHERE e."Id" = 1;

SELECT "SourceRecordId", "EvidencePath", "Contributor", "Version", "BaseScore"
FROM "VulnerabilityCvssMetrics"
WHERE "SourceRecordId" = 1 ORDER BY "EvidencePath";

SELECT "SourceRecordId", "Contributor", "UrlDigest", count(*)
FROM "VulnerabilityReferences"
WHERE "SourceRecordId" = 1
GROUP BY "SourceRecordId", "Contributor", "UrlDigest"
HAVING count(*) > 1;
```

## Change inventory

Created this Phase3C.md report and the following files.

- Controllers/NormalizationController.cs
- Application/Features/Normalization/Commands/NormalizeEvidenceCommand.cs
- Application/Features/Normalization/Commands/NormalizeEvidenceCommandHandler.cs
- Application/Features/Normalization/Commands/BackfillNormalizationCommand.cs
- Application/Features/Normalization/Commands/BackfillNormalizationCommandHandler.cs
- Application/Normalization/BackfillResultDto.cs
- WebApi/LocalDevelopmentOnlyAttribute.cs
- WebApi/NormalizationOperationFilter.cs
- tests/ThreatusionProj.Tests/ExecutionTestRepository.cs
- tests/ThreatusionProj.Tests/NormalizationApiTests.cs

Modified Application/Interfaces/Repositories/ISourceRecordRepository.cs and Infrastructure/Repositories/SourceRecordRepository.cs for selection, Application/Normalization/NormalizationResultDto.cs and NormalizationService.cs for an internal invalid-evidence flag, Application/Normalization/NormalizationStatus.cs for string serialization, and WebApi/DependencyInjection.cs for Swagger examples. No deletions. No persistence repository changes.

## Local verification

The existing running executable locked the default Debug build. It was left running. The following commands succeeded with isolated output.

```powershell
dotnet build ThreatusionProj.csproj --no-restore -p:DebugType=None -p:OutputPath=bin/phase3c/
dotnet test tests/ThreatusionProj.Tests/ThreatusionProj.Tests.csproj --no-restore -p:DebugType=None -p:OutputPath=bin/phase3c/
```

Build succeeded with zero warnings and errors. 32 passed, 0 failed, 1 skipped. Loopback Kestrel exercised both routes and Swagger with MediatR, EF InMemory evidence queries, real parsers and simulated persistence. Tests cover validation, status mapping, sparse and unordered IDs, filtering, repeated snapshots, counters, continuation after errors, cancellation and timeout resumption. Existing history and replay tests passed. No isolated PostgreSQL installation was detected, so the guarded PostgreSQL test stayed skipped. SQL execution, latency, locking and database constraints were not verified. Existing controller, handler, importer, client, migration and entity source hashes matched. The original 12 endpoints were not manually rerun. No shared database operations, migrations or Phase 3D work occurred.

