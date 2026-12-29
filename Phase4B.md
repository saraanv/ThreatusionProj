# Phase 4B — EPSS single-observation ingestion

## Contract and implementation

FIRST's [GET /epss reference](https://api.first.org/epss/), [global API parameters](https://api.first.org/) and [data guide](https://www.first.org/epss/data.html) document public current and historical lookup. The supplied www.first.org/epss/api URL was inaccessible through the documentation tool. The current FIRST reference was used instead. No live score was requested.

The typed IHttpClientFactory client sends GET https://api.first.org/data/v1/epss with cve, limit=1, offset=0 and optionally date=yyyy-MM-dd. Omission requests the current score. No API key, time series, bulk requests or page following. The client expects status OK, status-code 200, numeric total matching the zero or one data items, offset zero and positive limit. Extra fields are allowed. Duplicate keys are rejected. Live envelope behavior, including empty results, remains unverified.

HTTP uses 15 seconds per attempt, a 60-second total budget including backoff, 64 KiB maximum buffered response and Ingestion:Http:MaximumAttempts (default 3, clamped to 1–5). HttpRetrySender honors Retry-After or exponential backoff. Optional predicates restrict EPSS retries to 408, 429, 500, 502, 503, 504, timeouts, connection failures, DNS failures and premature response termination. Other clients retain their prior defaults. Caller cancellation propagates. No payload logging was added.

## Endpoint

LocalDevelopmentOnly requires Development and a loopback caller. POST /api/epss/import takes one required cveId and optional scoreDate. MediatR discovers the handler through existing assembly scanning. The handler coordinates the single import directly. A separate service would duplicate that entry point.

CVE input is trimmed and uppercased, with four ASCII year digits, at least four sequence digits and a 50-character maximum. Dates must parse exactly as invariant yyyy-MM-dd. FIRST documents history since 2021-04-14. Availability is left to FIRST. Returned CVE and any requested date must match. Both probabilities accept invariant fixed-point strings or JSON numbers from 0 through 1 with up to ten fractional digits. Exponents, excess scale, missing values and malformed numbers are rejected before decimal conversion.

HTTP 200 returns ingestionRunId, cveId, scoreDate, fetched, added, updated, skipped, evidenceAdded, matchedWithNvd, sourceRecordId, epssScore, percentile and status. NoData returns null evidence ID and probabilities, zero counters and the requested date if supplied. Completed covers additions and replays. Invalid requests return 400, disabled providers and integrity conflicts 409, malformed or failed upstream requests 502 and timeouts 504. Existing exception middleware handles cancellation and database errors with sanitized responses.

## Storage and run lifecycle

The repository resolves EPSS once via IThreatSourceRepository, registering Exploit Prediction Scoring System with the endpoint URL if absent. Existing provider metadata is preserved. Provider creation and the Running IngestionRun share one unit-of-work save. The existing tracker start method lacks BaseUrl and race handling, so this path uses the existing repositories directly. Disabled providers fail before HTTP. The final run lookup includes its provider to recheck identity and enablement.

JsonElement.GetRawText preserves each individual item including formatting and unknown fields. SHA-256 over its UTF-8 bytes produces uppercase hex without retrieval time. SourceRecord stores the provider, normalized CVE, raw text, hash, UTC retrieval time and nullable vulnerability link. Normalized values come from the same immutable parsed item. Different dates, corrections and even formatting differences produce distinct evidence. No historical payload is replaced.

A left join by provider, external CVE and hash checks the stored payload and every normalized value. Missing or inconsistent scores produce an explicit conflict. The existing unique score FK enforces at most one dependent. A matching replay returns the stored ID unchanged. New evidence looks up the matching Vulnerability ID only. No match leaves the FK null. A future correlation pass can join EPSS ExternalRecordId to Vulnerabilities.CveId and populate only null links after validation. Replays preserve existing links. NVD behavior is unchanged.

A single EF SaveChanges transaction commits new evidence, normalized score and successful run counters. Existing Npgsql retry configuration remains active. A PostgreSQL 23505 on the specific provider code or evidence index triggers one fresh-scope retry to read the winner and validate replay. No HTTP repeat is required for database contention. This strategy has not been exercised under PostgreSQL contention or ambiguous commit failures.

For a new item expect four SELECTs (provider, run with provider, evidence with score, vulnerability ID) and two SaveChanges calls (start and completion). Replay omits the vulnerability lookup. Empty responses omit both item lookups. New provider creation adds an INSERT to the first save. These are logical operations, not measured network round trips. Generated keys can require multiple commands. The batch is exactly one, with no per-page loop or parallel writes.

StartedAtUtc and CompletedAtUtc bound each run. FetchedCount counts validated items. AddedCount and EvidenceAddedCount are one only for a committed new pair. UpdatedCount stays zero. SkippedCount counts validated replays. MatchedCount reflects the stored NVD link. Empty results complete successfully. Failed and Cancelled runs use a fresh scope with a ten-second cleanup budget, a run lookup and a save of safe error text and fetched count. Completed runs are preserved. Failure before start can leave no run, and a database outage during cleanup can leave a Running row.

## Files

Created

- Application/Common/Exceptions/EpssConflictException.cs
- Application/DTOs/Epss/EpssImportResultDto.cs
- Application/DTOs/Epss/EpssObservation.cs
- Application/Features/Epss/Commands/ImportEpssCommand.cs
- Application/Features/Epss/Commands/ImportEpssCommandHandler.cs
- Application/Interfaces/Repositories/IEpssRepository.cs
- Application/Interfaces/Services/IEpssClient.cs
- Controllers/EpssController.cs
- Infrastructure/ExternalServices/Epss/EpssClient.cs
- Infrastructure/Repositories/EpssRepository.cs
- tests/ThreatusionProj.Tests/EpssImportTests.cs
- Phase4B.md

Modified Infrastructure/DependencyInjection.cs, Infrastructure/ExternalServices/HttpRetrySender.cs and tests/ThreatusionProj.Tests/NormalizedReadTests.cs (expected Swagger count only). No deletions. Phase 4A model and migration files and Rider changes were already present. No schema or dependency changes.

## Offline verification

- `dotnet build ThreatusionProj.sln --no-restore -p:DebugType=None` succeeded with zero warnings and errors.
- `dotnet test tests/ThreatusionProj.Tests/ThreatusionProj.Tests.csproj --no-restore -p:DebugType=None` ran with THREATFUSION_LOCAL_TEST=offline. 85 total, 83 passed, 0 failed, 2 skipped.
- Loopback Kestrel Swagger returned 25 operations including POST /api/epss/import. Existing route assertions passed.
- New tests use mocked FIRST HTTP and real repositories over EF InMemory. One test substitutes a failing unit of work before persistence. It verifies failure accounting only. No isolated PostgreSQL service or Docker executable was found. Existing ConcurrentCommitsAndReplay and FailureAfterSaveRollsBackSnapshot normalization tests require disposable PostgreSQL and were skipped. EPSS relational rollback, unique races, SQL translation and actual provider behavior still require isolated verification.
- No Supabase connection, shared reads or writes, live imports, migrations, credential edits, commits or pushes occurred.

## Manual testing only after explicit approval

Confirm the configured database target first. These POSTs can register the provider and write ingestion runs and evidence. From the project root in PowerShell start the API.

```powershell
$env:ASPNETCORE_ENVIRONMENT = 'Development'
dotnet run --project .\ThreatusionProj.csproj --no-launch-profile --no-restore -p:DebugType=None -- --urls http://127.0.0.1:5187
```

In a second PowerShell session inspect Swagger, request a current score, then repeat a historical lookup. Only identical raw results should replay.

```powershell
$base = 'http://127.0.0.1:5187'
Invoke-RestMethod "$base/swagger/v1/swagger.json"
$url = "$base/api/epss/import?cveId=CVE-2021-40438"
Invoke-RestMethod -Method Post -Uri $url
Invoke-RestMethod -Method Post -Uri "$url&scoreDate=2022-02-28"
Invoke-RestMethod -Method Post -Uri "$url&scoreDate=2022-02-28"
```

## Read-only PostgreSQL checks for later review

```sql
SELECT p."Code", p."Name", p."BaseUrl", p."IsEnabled", r.*
FROM "ThreatSources" p LEFT JOIN "IngestionRuns" r ON r."ThreatSourceId" = p."Id"
WHERE p."Code" = 'EPSS'
ORDER BY r."Id" DESC LIMIT 20;

SELECT s."Id", s."ExternalRecordId", s."VulnerabilityId", s."RetrievedAtUtc",
       s."PayloadHash", e."CveId", e."ScoreDate", e."EpssScore", e."Percentile"
FROM "SourceRecords" s JOIN "ThreatSources" p ON p."Id" = s."ThreatSourceId"
LEFT JOIN "VulnerabilityEpssScores" e ON e."SourceRecordId" = s."Id"
WHERE p."Code" = 'EPSS' AND s."ExternalRecordId" = 'CVE-2021-40438'
ORDER BY e."ScoreDate" DESC, s."RetrievedAtUtc" DESC, s."Id" DESC;

SELECT s."Id", count(e."Id") AS score_count
FROM "SourceRecords" s JOIN "ThreatSources" p ON p."Id" = s."ThreatSourceId"
LEFT JOIN "VulnerabilityEpssScores" e ON e."SourceRecordId" = s."Id"
WHERE p."Code" = 'EPSS'
GROUP BY s."Id"
HAVING count(e."Id") <> 1 OR bool_or(e."CveId" <> s."ExternalRecordId");
```
