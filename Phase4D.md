# Phase 4D — unified intelligence and EPSS correlation

## Architecture and contract

IntelligenceController continues to normalize the CVE and dispatch GetVulnerabilityIntelligenceQuery through MediatR. Its handler already combined IVulnerabilityRepository, ICisaKevRepository and ISourceRecordRepository and treated raw evidence alone as a known CVE. It now also uses the registered IEpssReadRepository. No additional route or service registration was needed. Existing access controls remain in effect. Dedicated EPSS routes retain Development loopback protection.

GET /api/vulnerabilities/{cveId}/intelligence retains the NVD, KEV and evidence fields and adds

| JSON property | Meaning |
| --- | --- |
| epssAvailable | True when a consistent normalized observation exists, including a score of zero |
| epssScore | Nullable decimal 30-day exploitation probability |
| epssPercentile | Nullable decimal relative rank |
| epssScoreDate | Nullable provider date, yyyy-MM-dd |
| epssEvidence | Nullable ProvenanceDto containing sourceRecordId, sourceCode, sourceName, externalRecordId and retrievedAtUtc |
| epssObservationCount | All matching observations, including historical same-day corrections |

The seven nonempty combinations are NVD, CISA_KEV, EPSS, NVD + CISA_KEV, NVD + EPSS, CISA_KEV + EPSS and all three. A valid EPSS-only CVE returns 200 with absent NVD and KEV data left null and their flags false. Missing local KEV says nothing conclusive about exploitation. Scores remain numeric on the 0–1 scale. No history or raw payload is embedded.

Invalid CVE syntax returns 400. No vulnerability, KEV entry or matching evidence returns 404. Raw EPSS alone continues to return 200 and contributes to availableSources and evidenceCount. With no valid score the EPSS flag is false, count is zero and all four optional fields are null.

## Selection and evidence

The summary composes the dedicated Latest projection with a scalar count in the same SQL statement. All EPSS reads require provider code EPSS and normalized CveId equal to ExternalRecordId. This tightens handling of corrupt rows across dedicated reads too. Disabled providers remain readable. The latest row uses descending ScoreDate, RetrievedAtUtc and SourceRecordId. GET /api/vulnerabilities/{cveId}/epss/history retains corrections.

The existing evidence summary matches external ID or linked vulnerability CVE and counts each SourceRecord once. LatestEvidenceRetrievedAtUtc is the maximum across those records independently of score date. The evidence list's latest provider snapshot remains separate. AvailableSources retains distinct raw provider codes plus NVD and KEV when their respective entities exist, sorted ordinally. Nullable links need no synthetic vulnerability.

A successful lookup uses six sequential database queries, excluding retries. NVD and KEV use one each, the existing evidence summary uses count, maximum and distinct codes, and EPSS uses one bounded latest-plus-count projection. Unknown CVEs stop after five. Reads use no tracking and fetch no payload JSON. Separate reads can see different concurrent commits. No new indexes or timeouts are proposed without actual plans.

## Ingestion and persistence

ImportNvdCommandHandler invokes NvdSinglePageImportService. ImportNvdBulkCommandHandler delegates to NvdImportService, whose ImportPageAsync commits each page. Both collect normalized IDs after item validation and before duplicate evidence suppression. A valid replay therefore retries linkage even when no new NVD evidence is needed. The existing CISA match loops remain intact.

Both call SourceRecordRepository.StageEpssLinksAsync before the page save. Eligible tracked targets have a valid normalized CVE, IsDeleted false and no DeletedAt. No global soft-delete filter existed. The same eligibility guard now protects new EPSS evidence when NVD arrived first. No preexisting link is repaired or removed.

For each eligible page one additional SELECT projects EPSS evidence IDs, external IDs, existing links and a normalized mismatch check. No per-CVE queries, payload reads or score writes. Raw-only evidence with a matching external ID is eligible because it has no contradictory normalized row. It remains raw-only. All dates and corrections are considered. Conflicting non-null links and contradictory score IDs are preserved and logged by record ID without failing the page. A correct existing link is skipped. Each new relationship produces an FK update in EF's existing save batches, so physical write round trips can grow with batch size. There is no separate per-row save.

The repository reuses tracked records or attaches an unchanged key-only record and assigns the tracked vulnerability navigation. EF propagates generated keys. Only VulnerabilityId is staged on existing EPSS evidence. IDs, provider, external ID, JSON, hash, retrieval timestamp and every normalized score field are preserved. No new EPSS rows are created.

The existing unit of work calls SaveChangesAsync once per page. Relational EF normally commits the NVD changes, CISA associations, EPSS links and page counters together. No nested transaction or bulk-wide lock was added. The tracker starts runs separately. Regular completion is in the page save and bulk finalization is separate. Earlier bulk pages survive later failures. Existing Npgsql retry configuration (three retries, up to ten seconds delay) is unchanged. Cancellation flows through queries, staging and save. Existing failure/cancellation cleanup uses a separate scope.

FetchedCount counts page items, AddedCount newly saved vulnerabilities, UpdatedCount changed NVD evidence applied to existing vulnerabilities, SkippedCount invalid or duplicate items, EvidenceAddedCount new NVD evidence and MatchedCount newly matched KEV entries. EPSS linkage changes none of them. No correlation counter was added.

### Limits

Candidate reads precede the save. Concurrent EPSS and NVD imports may both miss the other's uncommitted record. Replay the bounded NVD page after both commit. An EPSS replay alone preserves the existing record. The FK is not a concurrency token. An out-of-band conflicting edit after the lookup is not protected by a conditional update. Avoid concurrent manual relinking. Existing conflicts require separate human review. Relational rollback, contention, ambiguous commits and network latency remain unverified. Generic normalization still covers its original categories and parsers, with EPSS maintained separately. No generic normalization changes, fusion or risk scoring were introduced.

## Changed files

Created Phase4D.md and tests/ThreatusionProj.Tests/UnifiedIntelligenceTests.cs.

Modified

- Application/DTOs/Intelligence/VulnerabilityIntelligenceDto.cs
- Application/Features/Intelligence/Queries/GetVulnerabilityIntelligenceQueryHandler.cs
- Application/Interfaces/Repositories/IEpssReadRepository.cs
- Application/Interfaces/Repositories/ISourceRecordRepository.cs
- Application/Services/NvdImportService.cs
- Application/Services/NvdSinglePageImportService.cs
- Controllers/IntelligenceController.cs
- Infrastructure/Repositories/EpssReadRepository.cs
- Infrastructure/Repositories/EpssRepository.cs
- Infrastructure/Repositories/SourceRecordRepository.cs
- WebApi/EpssReadOperationFilter.cs
- tests/ThreatusionProj.Tests/EpssImportTests.cs
- tests/ThreatusionProj.Tests/EpssReadTranslationTests.cs
- tests/ThreatusionProj.Tests/NvdSinglePageImportTests.cs

No deletions. The existing Rider workspace modification is unrelated.

## Offline verification

- `dotnet build ThreatusionProj.sln --no-restore -c Release -p:DebugType=None` succeeded with 0 warnings and 0 errors.
- With THREATFUSION_LOCAL_TEST=offline, `dotnet test tests/ThreatusionProj.Tests/ThreatusionProj.Tests.csproj --no-restore -c Release -p:DebugType=None` ran 135 cases, 133 passed, 0 failed and 2 skipped. This adds 17 passing cases to the baseline.
- Kestrel loopback HTTP tests used isolated EF InMemory stores and a fake NVD client. They covered all provider combinations, missing data, zero, corrections and provenance, both import paths, replay, updates, invalid targets, conflicts, raw evidence and ingestion run reads. Runtime Swagger verified 28 operations and all six new schema properties including four nullable fields. Existing route assertions were retained.
- Existing mocked FIRST tests cover NVD-first ingestion. The direct repository cancellation test and simulated unit-of-work failure use InMemory. The failure test checks the staged FK and unchanged store before any successful save. This is not a relational rollback test. No new standalone pure unit suite was introduced.
- Npgsql ToQueryString verified the composed count, order and limit, and batched candidate identity and EXISTS checks without selecting raw JSON. This verifies translation only.
- No local PostgreSQL service, postgres command or Docker executable was found. PostgresNormalizationTests.ConcurrentCommitsAndReplay and FailureAfterSaveRollsBackSnapshot remained skipped. No actual PostgreSQL execution was tested. No shared database connection, read, write, live upstream call, migration, model snapshot, dependency or credential change, commit or push occurred.

## Manual verification after approval only

These commands were not executed. Confirm the configured target before starting. Use a separate PowerShell terminal from the repository root.

```powershell
$env:ASPNETCORE_ENVIRONMENT = 'Development'
dotnet .\bin\Release\net8.0\ThreatusionProj.dll --urls http://127.0.0.1:5190
```

### Read-only HTTP checks

In a second terminal keep the following variables available through the checks.

```powershell
$base = 'http://127.0.0.1:5190'
$target = 'CVE-2021-44228'
$ids = 'CVE-2026-104931',$target,'CVE-2026-110355','CVE-2026-156442'
foreach ($id in $ids) {
    Invoke-RestMethod "$base/api/vulnerabilities/$id/intelligence" | ConvertTo-Json -Depth 6
}
foreach ($id in 'bad','CVE-2099-99999999') {
    try { Invoke-RestMethod "$base/api/vulnerabilities/$id/intelligence" }
    catch { [int]$_.Exception.Response.StatusCode }
}
foreach ($id in 'CVE-2026-104931',$target) {
    $path = "$base/api/vulnerabilities/$id"
    $info = Invoke-RestMethod "$path/intelligence"
    $score = Invoke-RestMethod "$path/epss"
    $history = Invoke-RestMethod "$path/epss/history"
    if ($info.epssEvidence.sourceRecordId -ne $score.evidence.sourceRecordId -or
        $info.epssScore -ne $score.epssScore -or $info.epssPercentile -ne $score.percentile -or
        $info.epssScoreDate -ne $score.scoreDate -or $info.epssObservationCount -ne $history.totalCount) {
        throw "EPSS mismatch for $id"
    }
    Invoke-RestMethod "$path/evidence" | ConvertTo-Json -Depth 6
}
foreach ($number in 444,445,446) {
    $raw = Invoke-RestMethod "$base/api/evidence/$number"
    $score = Invoke-RestMethod "$base/api/evidence/$number/epss"
    if ($raw.payloadHash -ne $score.payloadHash) { throw "Hash mismatch for $number" }
    $raw | Select-Object id,sourceCode,externalRecordId,vulnerabilityId,retrievedAtUtc,payloadHash
}
$swagger = Invoke-RestMethod "$base/swagger/v1/swagger.json"
@($swagger.paths.PSObject.Properties | ForEach-Object {
    $_.Value.PSObject.Properties.Name | Where-Object { $_ -in 'get','post','put','patch','delete','options','head','trace' }
}).Count
$swagger.components.schemas.VulnerabilityIntelligenceDto.properties
```

Expect 28 operations, 400 for bad input and 404 for the synthetic valid ID if absent. Based on the supplied data only, before any changes

- CVE-2026-104931 has NVD ID 1, CVSS 4.6 MEDIUM, no local KEV, three evidence records and two scores. Latest is 444 on 2026-12-29 at 0.00387 and percentile 0.34380. Historical 445 on 2026-12-28 has 0.00387 and 0.34403. Its later retrieval determines latestEvidenceRetrievedAtUtc, 2026-12-29T16:25:57.375468+00:00.
- CVE-2021-44228 returns 200 with EPSS only, evidence 446, score ID 3, 2026-12-29, 0.99999 and 1.00000, one observation and null vulnerability link.
- CVE-2026-110355 has NVD, false EPSS availability, zero observations and four null EPSS fields.
- CVE-2026-156442 should remain KEV-only if its local state has not changed.

### Read-only SQL before, after and after replay

Run both SELECTs in the approved PostgreSQL SQL console at all three checkpoints. Save ordered results locally for comparison. The first query covers every EPSS record and score, excludes the mutable FK from the identity snapshot and compares payload bytes by SHA-256 without exporting raw JSON. All result rows and values should match across checkpoints in a quiet dataset. The second isolates linkage. Check for unrelated changes before attributing differences to this import.

```sql
SELECT r."Id", r."ThreatSourceId", r."ExternalRecordId", r."RetrievedAtUtc",
       r."PayloadHash", upper(encode(sha256(convert_to(r."PayloadJson",'UTF8')), 'hex')) AS computed_hash,
       e."Id" AS score_id, e."SourceRecordId", e."CveId", e."ScoreDate", e."EpssScore", e."Percentile"
FROM "SourceRecords" r
JOIN "ThreatSources" p ON p."Id" = r."ThreatSourceId"
LEFT JOIN "VulnerabilityEpssScores" e ON e."SourceRecordId" = r."Id"
WHERE p."Code" = 'EPSS'
ORDER BY r."Id";

SELECT r."Id", r."ExternalRecordId", r."VulnerabilityId", v."CveId", v."IsDeleted"
FROM "SourceRecords" r
JOIN "ThreatSources" p ON p."Id" = r."ThreatSourceId"
LEFT JOIN "Vulnerabilities" v ON v."Id" = r."VulnerabilityId"
WHERE p."Code" = 'EPSS'
ORDER BY r."Id";
```

### Live upstream preview only after approval

The API uses publication date bounds, inclusive from midnight through 23:59:59.999, and resultsPerPage from 1 to 2000. It has no CVE filter. The regular import fetches index zero. Bulk can page further and is unnecessary here. The following candidate day is unverified. A configured NVD key is required. The preview calls NVD but does not import.

```powershell
$range = 'startDate=2021-12-10&endDate=2021-12-10&resultsPerPage=1'
$preview = Invoke-RestMethod "$base/api/nvd/test?$range"
$preview | Select-Object id,published
```

If the first result is different, stop. Do not widen the page or range automatically. Use an isolated copy with the fake client for exact targeting. Preview and import are independent requests. Even if preview matches, ordering may change. If a single specific CVE must be guaranteed, skip the live POST.

### Database-changing commands requiring separate explicit approval

Only if the one-result scope and upstream ordering risk are accepted, use the regular import. Do not use bulk. Recheck the SQL and HTTP results before authorizing replay.

```powershell
function Invoke-VerifiedNvdPage {
    $page = Invoke-RestMethod "$base/api/nvd/test?$range"
    if (@($page).Count -ne 1 -or $page.id -ne $target) { throw 'Target absent from first result. Stop.' }
    $run = Invoke-RestMethod -Method Post -Uri "$base/api/nvd/import?$range"
    $run
    Invoke-RestMethod "$base/api/ingestion-runs/$($run.ingestionRunId)"
}
Invoke-VerifiedNvdPage
```

Read-only follow-up

```powershell
Invoke-RestMethod "$base/api/vulnerabilities/$target/intelligence" | ConvertTo-Json -Depth 6
Invoke-RestMethod "$base/api/evidence/446/epss" | ConvertTo-Json -Depth 6
Invoke-RestMethod "$base/api/vulnerabilities/$target/evidence" | ConvertTo-Json -Depth 6
```

Expect NVD availability, a real matching FK on 446 and the same EPSS observation. New NVD evidence increases total evidence independently. Repeat the two SQL checks. Replay is another write and creates another run. After approval in the same terminal run

```powershell
Invoke-VerifiedNvdPage
```

With identical upstream JSON expect one skipped NVD item, zero saved, updated and evidence-added counts and unchanged links. A changed payload can legitimately add NVD evidence. Repeat the read-only HTTP and SQL regression checks. No EPSS observation should be duplicated.
