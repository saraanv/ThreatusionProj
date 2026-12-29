# Phase 4D extension — targeted NVD import

## Implementation

GET /api/nvd/test and POST /api/nvd/import now accept one CVE. This supersedes the date-range workaround in Phase4D.md. The bulk action is unchanged. No new routes, response DTOs, repository methods, timeouts, dependencies or schema changes were needed.

NvdController passes the normalized target through the existing MediatR query or command. INvdClient and NvdClient expose a targeted page. The same HTTP send method handles configured key headers, cancellation, timeouts and retry policy in both modes. The targeted URI is `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228`. It never requests a date page as a fallback.

## Request and result rules

- Supply cveId alone. Input is trimmed and uppercased, with the shared maximum length of 50, four ASCII year digits and at least four sequence digits. Empty, repeated, malformed and comma-separated IDs return 400. Any additional query key, including blank dates or pagination, also returns 400 in targeted mode.
- Without cveId, the existing validator still requires startDate and endDate in yyyy-MM-dd order with at most 120 days between them. resultsPerPage defaults to 10 and accepts 1 through 2000.
- The targeted response must contain a vulnerabilities array with zero or one element, startIndex zero and matching totalResults. If present, resultsPerPage must accommodate the array. A returned CVE must match the request ignoring case and have parseable publication data. Duplicate fields in the envelope, item or CVE, unexpected counts, mismatches and invalid JSON raise a sanitized upstream failure (502). The import also checks identity before loading the batch.
- Preview returns the existing JSON array. A valid empty response gives HTTP 200 with [] or a completed import with zero counts and an explicit message. No vulnerability or evidence is added. A failed upstream import can still create an NVD provider and failed run because tracking starts before retrieval.
- Examples include `GET /api/nvd/test?cveId=CVE-2021-44228`, `POST /api/nvd/import?cveId=CVE-2021-44228` and the existing `GET /api/nvd/test?startDate=2025-01-01&endDate=2025-01-01&resultsPerPage=10`.

## Persistence and correlation

The existing parser clones the original individual cve JSON. The regular page pipeline hashes its UTF-8 bytes with SHA-256. Identical evidence is skipped and changed payloads append evidence and update NVD fields. Valid replays still reach correlation. The existing page save includes the vulnerability, NVD evidence, KEV matches, eligible historical EPSS links and run counters. Provider/run start and failure cleanup retain their separate scopes. Cancellation propagates and marks a started run cancelled.

EPSS linkage changes only the nullable vulnerability FK on matching eligible records. Existing valid links stay intact. Conflicting links and inconsistent normalized identities are preserved and logged. EPSS scores, record IDs, raw payloads, hashes and retrieval times remain unchanged. EPSS linkage does not increment NVD evidence, matched, added or updated counters. Matched retains its KEV meaning.

## Extension files

Created

- Application/Common/Validation/CveIdValidator.cs
- WebApi/NvdSelectionOperationFilter.cs
- tests/ThreatusionProj.Tests/TargetedNvdTests.cs
- Phase4D-TargetedNvdImport.md

Modified

- Application/DTOs/Epss/EpssObservation.cs (delegates the existing format rule to the shared validator)
- Application/Features/Nvd/Commands/ImportNvdCommand.cs
- Application/Features/Nvd/Commands/ImportNvdCommandHandler.cs
- Application/Features/Nvd/Queries/GetNvdCvesQuery.cs
- Application/Features/Nvd/Queries/GetNvdCvesQueryHandler.cs
- Application/Interfaces/Services/INvdClient.cs
- Application/Services/NvdSinglePageImportService.cs
- Controllers/NvdController.cs
- Infrastructure/ExternalServices/Nvd/NvdClient.cs
- WebApi/DependencyInjection.cs
- tests/ThreatusionProj.Tests/FakeNvdClient.cs

No deletions. Earlier Phase 4D changes and the Rider workspace change were present before this extension.

## Offline verification

- `dotnet build ThreatusionProj.sln --no-restore -c Release -p:DebugType=None` succeeded with 0 warnings and 0 errors.
- With THREATFUSION_LOCAL_TEST=offline, `dotnet test tests/ThreatusionProj.Tests/ThreatusionProj.Tests.csproj --no-restore -c Release -p:DebugType=None` ran 158 tests. 156 passed, 0 failed and 2 skipped. The baseline was 133 passing, giving 23 new passing cases.
- Loopback Kestrel Swagger returned exactly 28 operations. The two regular operations document cveId and the bulk operation has no such parameter.
- Mock HTTP and isolated EF InMemory tests exercise the exact URI, lowercase normalization, preview, invalid requests, unexpected upstream data, empty results, both ingestion orders, KEV and EPSS links, raw evidence, replay, changed NVD payloads, cancellation, failed persistence and date-range defaults. The initial fixture lacked an in-memory configuration provider after clearing defaults. Adding it fixed setup without credentials.
- The two existing isolated PostgreSQL normalization tests, ConcurrentCommitsAndReplay and FailureAfterSaveRollsBackSnapshot, stayed disabled. A failing unit of work verifies pre-save failure behavior only. PostgreSQL execution, rollback, concurrency, live API availability, actual key configuration and current data remain unverified. A simultaneous EPSS insert may miss the NVD page lookup. Replay the targeted request after both commits to pick up eligible missed links. The existing read-before-save conflict check cannot guard concurrent out-of-band relinking.
- No live requests, shared database access, secret inspection, migrations, commits or pushes occurred. The existing running app was left alone.

## Later manual verification only after approval

Confirm the intended configuration and start the verified Release build on a separate free loopback port from the project root.

```powershell
$env:ASPNETCORE_ENVIRONMENT = 'Development'
dotnet .\bin\Release\net8.0\ThreatusionProj.dll --urls http://127.0.0.1:5191
```

### Read-only checks including a live upstream preview

In another terminal, retain the variables for the write and follow-up checks. Evidence 446 is the supplied reference. Stop if it no longer represents the expected unlinked target.

```powershell
$base = 'http://127.0.0.1:5191'
$id = 'CVE-2021-44228'
$path = "$base/api/vulnerabilities/$id"
$before = Invoke-RestMethod "$base/api/evidence/446/epss"
if ($before.cveId -ne $id -or $before.linkedToNvdVulnerability) { throw 'Recheck initial evidence state.' }
Invoke-RestMethod "$path/intelligence" | ConvertTo-Json -Depth 6
$preview = Invoke-RestMethod "$base/api/nvd/test?cveId=$id"
if (@($preview).Count -ne 1 -or $preview[0].id -ne $id) { throw 'Unexpected NVD preview.' }
$preview | Select-Object id,published,status
```

### Database-changing import after explicit approval

```powershell
$run = Invoke-RestMethod -Method Post -Uri "$base/api/nvd/import?cveId=$id"
$run
```

### Read-only follow-up

```powershell
Invoke-RestMethod "$base/api/ingestion-runs/$($run.ingestionRunId)"
Invoke-RestMethod "$path/intelligence" | ConvertTo-Json -Depth 6
Invoke-RestMethod "$path/evidence" | ConvertTo-Json -Depth 6
$after = Invoke-RestMethod "$base/api/evidence/446/epss"
if (!$after.linkedToNvdVulnerability -or !$after.vulnerabilityId) { throw 'Expected NVD link.' }
foreach ($key in 'id','cveId','epssScore','percentile','scoreDate','payloadHash') {
    if ($before.$key -ne $after.$key) { throw "Changed $key" }
}
if (($before.evidence | ConvertTo-Json -Compress) -ne ($after.evidence | ConvertTo-Json -Compress)) {
    throw 'Changed evidence provenance.'
}
```

Optional replay writes another run and requires approval. With identical NVD JSON expect one skipped item and zero new evidence. If upstream data changed, an NVD update and new evidence can be legitimate.

```powershell
Invoke-RestMethod -Method Post -Uri "$base/api/nvd/import?cveId=$id"
```
