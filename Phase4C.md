# Phase 4C — EPSS intelligence reads

## Architecture and access

The existing intelligence and evidence controllers dispatch MediatR queries. Normalized intelligence adds LocalDevelopmentOnly, typed projections, a scoped repository, a Swagger operation filter and a maximum page size of 100. The new EpssReadController follows that normalized read convention, including Development and loopback access. The existing assembly scan discovers three query handlers. The existing exception handler and EPSS CVE and date validators are reused.

VulnerabilityEpssScore has a required unique SourceRecordId. SourceRecord identifies the ThreatSource and has a nullable VulnerabilityId. Reads filter on the EPSS provider code without testing IsEnabled, preserving historical access after ingestion is disabled. Neither a Vulnerability row nor an active feed is required. No changes were made to unified intelligence, raw evidence, normalization or ingestion.

## GET contracts

| Route | Success | Other outcomes |
| --- | --- | --- |
| /api/vulnerabilities/{cveId}/epss | 200 with the globally latest observation | 400 invalid CVE, 404 no EPSS observation |
| /api/vulnerabilities/{cveId}/epss/history | 200 with a page, including empty results | 400 invalid CVE or parameters |
| /api/evidence/{id}/epss | 200 with the exact observation and hash | 400 invalid positive Int64, 404 missing evidence, wrong provider or missing score |

CVE input is trimmed and uppercased, with a 50-character limit and CVE-YYYY-NNNN format allowing longer sequence numbers. Evidence lookup uses SourceRecordId. The separate observation Id identifies the normalized row.

EpssScoreDto serializes id, cveId, scoreDate, epssScore, percentile, nullable vulnerabilityId, linkedToNvdVulnerability, evidence and isLatestObservation. Only exact evidence adds top-level payloadHash from storage. The existing ProvenanceDto supplies sourceRecordId, sourceCode, sourceName, externalRecordId and retrievedAtUtc. The linkage flag reflects the stored nullable FK. A missing score is never converted to zero. Decimal JSON numbers preserve 30-day exploitation probability and relative rank on their original 0–1 scale. No severity or fusion calculation is performed.

## Ordering and paging

All observations sort by ScoreDate descending, then SourceRecord.RetrievedAtUtc descending, then SourceRecordId descending. This puts a later import of an older score behind newer dates. Global latest compares the full EPSS history for the same CVE even when a page or date range excludes the winner.

History returns NormalizedPage<EpssScoreDto> with pageNumber, pageSize, totalCount and items. Optional fromDate and toDate use exact yyyy-MM-dd calendar dates and inclusive ScoreDate bounds. Either may be omitted. Empty dates, reversed ranges, repeated parameters, invalid booleans and overflowing offsets are rejected. pageNumber defaults to 1, pageSize to 20 with range 1–100. latestPerDate defaults to false and retains every correction. True selects the most recent retrieval per filtered date, breaking ties by larger evidence ID. Counting follows selection and precedes pagination.

## Repository and verification

EpssReadRepository uses asynchronous AsNoTracking projections and propagates cancellation. All filtering, ordering, per-date selection and paging stay in the database. Correlated ordered scalar subqueries select the winning evidence ID per date and globally. There are no Includes, per-item network calls, explicit read transactions or saves. The score date and CVE composite index and unique evidence index already support the lookup patterns. No index change proposed without execution plans.

Expected database queries excluding retries

- Latest and exact evidence each use one query.
- History uses one count and one bounded page query. It skips the second query for empty or out-of-range pages. Concurrent imports can change results between count and page because these are independent reads.

An existing process locked the Debug executable. It was left running and verification used Release instead.

- `dotnet build ThreatusionProj.sln --no-restore -c Release -p:DebugType=None` succeeded with zero warnings and errors.
- With THREATFUSION_LOCAL_TEST=offline, `dotnet test tests/ThreatusionProj.Tests/ThreatusionProj.Tests.csproj --no-restore -c Release -p:DebugType=None` ran 118 tests. 116 passed, 0 failed, 2 skipped. This adds 33 passing cases to the baseline.
- New coverage includes 30 loopback HTTP cases using Kestrel with synthetic EF InMemory data, one direct InMemory repository cancellation and tracking test, and two offline Npgsql translation cases. No separate pure unit tests were added. Existing runtime Swagger tests now verify 28 operations, including the three GETs, the import POST and previous normalized routes.
- ToQueryString verified the production projections for latest, evidence and both history modes, including ordering, bounded subqueries, date predicates and pagination. No payload JSON or vulnerability table is selected. Only exact evidence references the stored hash column. Other projections can emit a NULL alias. The initial assertion incorrectly matched this alias and was corrected.
- Existing PostgresNormalizationTests.ConcurrentCommitsAndReplay and FailureAfterSaveRollsBackSnapshot were skipped because they require an isolated writable PostgreSQL database. No PostgreSQL execution, query plan, latency or live data verification was performed. No Supabase access, live FIRST calls, migrations, schema changes, commits or pushes occurred. No functional scope deviations.

## Files

Created

- Application/DTOs/Epss/EpssScoreDto.cs
- Application/Features/Epss/Queries/GetLatestEpssScoreQuery.cs
- Application/Features/Epss/Queries/GetLatestEpssScoreQueryHandler.cs
- Application/Features/Epss/Queries/GetEpssHistoryQuery.cs
- Application/Features/Epss/Queries/GetEpssHistoryQueryHandler.cs
- Application/Features/Epss/Queries/GetEvidenceEpssQuery.cs
- Application/Features/Epss/Queries/GetEvidenceEpssQueryHandler.cs
- Application/Interfaces/Repositories/IEpssReadRepository.cs
- Infrastructure/Repositories/EpssReadRepository.cs
- Controllers/EpssReadController.cs
- WebApi/EpssReadOperationFilter.cs
- tests/ThreatusionProj.Tests/EpssReadTests.cs
- tests/ThreatusionProj.Tests/EpssReadTranslationTests.cs
- Phase4C.md

Modified Infrastructure/DependencyInjection.cs, WebApi/DependencyInjection.cs, tests/ThreatusionProj.Tests/EpssImportTests.cs and tests/ThreatusionProj.Tests/NormalizedReadTests.cs. No deletions. The existing Rider workspace modification was unrelated.

## Later manual verification after approval

From the repository root in PowerShell, start the verified Release build with the intended database configuration.

```powershell
$env:ASPNETCORE_ENVIRONMENT = 'Development'
dotnet .\bin\Release\net8.0\ThreatusionProj.dll --urls http://127.0.0.1:5189
```

In another PowerShell window run the following reads only after approval.

```powershell
$base = 'http://127.0.0.1:5189'
$path = "$base/api/vulnerabilities/CVE-2026-104931/epss"
Invoke-RestMethod "$base/swagger/v1/swagger.json"
Invoke-RestMethod $path
Invoke-RestMethod "$path/history" | ConvertTo-Json -Depth 6
Invoke-RestMethod "$path/history?fromDate=2026-12-28&toDate=2026-12-28" | ConvertTo-Json -Depth 6
Invoke-RestMethod "$path/history?latestPerDate=true&pageNumber=2&pageSize=1" | ConvertTo-Json -Depth 6
Invoke-RestMethod "$base/api/vulnerabilities/CVE-2021-44228/epss"
Invoke-RestMethod "$base/api/vulnerabilities/CVE-2021-44228/epss/history" | ConvertTo-Json -Depth 6
foreach ($id in 444,445,446) {
    Invoke-RestMethod "$base/api/evidence/$id/epss" | ConvertTo-Json -Depth 6
}
```

Expected results based solely on the supplied observations, assuming no subsequent changes

| CVE | Score ID | Evidence ID | Vulnerability ID | Score date | Score | Percentile | Global latest |
| --- | ---: | ---: | --- | --- | ---: | ---: | --- |
| CVE-2026-104931 | 1 | 444 | 1 | 2026-12-29 | 0.00387 | 0.34380 | true |
| CVE-2026-104931 | 2 | 445 | 1 | 2026-12-28 | 0.00387 | 0.34403 | false |
| CVE-2021-44228 | 3 | 446 | null | 2026-12-29 | 0.99999 | 1.00000 | true |

The first CVE returns 444 then 445, with totalCount 2 in either history mode. The single-day filter returns only 445 with totalCount 1 and a false latest flag. Page two with size one returns 445 with totalCount 2. Evidence 446 remains readable with linkedToNvdVulnerability false. Exact lookups should include their stored hashes, whose values were not supplied.
