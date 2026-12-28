# Phase 3D — Normalized intelligence reads

## Scope and access

Ten GET operations read normalized relational rows. No parser, import, normalization service, write repository, lock, transaction, schema change or external HTTP client is involved. Existing Phase 3C latency issues and PostgreSQL rollback and concurrency verification remain open.

All ten actions use the existing LocalDevelopmentOnly filter. Run in Development and access the app over loopback. Other callers get 404. Keep local proxies private. This restriction is not authentication. Swagger UI is available at /swagger in Development.

## Contracts

CVE routes use /api/vulnerabilities/{cveId} as their prefix. All requests are GET without a body.

| Path | Response | Content |
|---|---|---|
| /cvss | `NormalizedPage<CvssMetricDto>` | All stored versions, sources, score components and vector fields. SupplementalMetrics retains the normalized JSONB text representation. |
| /weaknesses | `NormalizedPage<WeaknessDto>` | Original values, optional canonical CWE, language, contributor and metricType. NVD sentinel strings remain original values. |
| /references | `NormalizedPage<ReferenceDto>` | URL and contributor with tags. No URL digest. Equal URLs in different evidence stay separate. |
| /affected-products | `NormalizedPage<AffectedProductDto>` | Each product contains versions with changes. Strings, statuses and boundaries retain source values. |
| /configurations | `NormalizedPage<ConfigurationDto>` | Each configuration contains root nodes, each with children and matches. Operators, negation, false vulnerability flags, criteria, components and version bounds remain intact. |
| /tags | `NormalizedPage<CveTagDto>` | Contributor-attributed CVE tags, independent of reference tags. |
| /ssvc | `NormalizedPage<SsvcAssessmentDto>` | Role, assessment version and timestamp, exploitation, automatable and technical impact. |
| /snapshots | `NormalizedPage<SnapshotDto>` | Historical evidence by default, including snapshots with zero normalized rows. |
| /normalized | `OverviewDto` | All-evidence totals and selected coverage per provider and overall. |
| /api/evidence/{id}/normalized | `DetailsDto` | One exact snapshot and all seven top-level category lists. No other snapshots' normalized values. |

### Request rules

- CVE IDs are trimmed, uppercased, limited to 50 characters and validated as CVE, four year digits and at least four sequence digits separated by hyphens.
- All nine CVE routes accept optional sourceCode, sourceRecordId and latestOnly. Codes are trimmed, uppercased and limited to 1–30 ASCII letters, digits, hyphens or underscores. A syntactically valid code with no matches yields zero selected rows for a known CVE. Positive 64-bit IDs are required.
- latestOnly defaults to true except on snapshots, where it defaults to false. The newest raw evidence per provider wins by retrievedAtUtc descending then sourceRecordId descending. An older normalized snapshot is never substituted. Explicit sourceRecordId overrides either latestOnly value but must match both CVE and optional source.
- The eight paginated routes accept pageNumber (one-based, default 1) and pageSize (1–100, default 20). Offsets exceeding Int32 are invalid. Apply provider and ownership filters before pagination. Root order is retrieval time descending, source record ID descending, normalized row ID ascending. Child IDs sort ascending. Each tree, reference and product stays together. Page boundaries may shift between requests as imports arrive.
- A known identity can come from Vulnerabilities, CisaKevEntries, an external evidence ID or the linked vulnerability's CVE. CISA-only evidence with null VulnerabilityId remains eligible. No match for an explicit evidence selection, unknown CVE or missing evidence returns 404. Known CVEs can return 200 with no rows. Malformed query values and invalid bounds return 400. A nonnumeric evidence route segment fails the long route constraint with 404. Existing sanitized exception handling applies to database and cancellation failures.

### Response fields

The API serializes camelCase JSON. NormalizedPage contains pageNumber, pageSize, totalCount and items. Child provenance is inherited from the enclosing root. Each normalized root exposes evidence with sourceRecordId, sourceCode, sourceName, externalRecordId and retrievedAtUtc. Contributor represents the original assessment authority where present. EvidencePath identifies source occurrences where the entity has it. Reference identity uses the stored reference ID and source attribution. No raw PayloadJson is selected.

SnapshotDto contains evidence, payloadHash, metadata (ID and lastModifiedUtc if available), isLatestForSource, counts and hasNormalizedRows. DetailsDto contains snapshot, cvss, weaknesses, references, affectedProducts, configurations, tags and ssvc. Snapshot counts include child rows. Data availability means some rows were observed. It does not certify completeness.

OverviewDto contains cveId, availableSources, sources, totalEvidenceCount, latestRetrievedAtUtc, selectedEvidenceCount, selectedWithRows, selectedWithoutRows, counts and hasNormalizedRows. Totals and latest retrieval cover all matching raw snapshots, even with filters. Source summaries list providers with evidence, including zero selected rows. Available sources also include NVD or CISA_KEV when a corresponding structured record exists without evidence. Only selected evidence contributes normalized counts and coverage. There is no persistent success/empty/failure marker. Zero rows may mean no extraction, unsupported fields, failed execution, or unprocessed evidence. No absence of underlying intelligence is inferred.

NormalizedCountsDto fields and scalar row fields below use CLR casing. Entity values remain nullable according to the mappings. Parent links are expressed as nested DTOs. IDs refer to normalized rows unless identified as sourceRecordId.

- **CvssMetric** — Id, EvidencePath, Contributor?, Version?, MetricType?, VectorString?, BaseScore?, BaseSeverity?, ExploitabilityScore?, ImpactScore?, AttackVector?, AttackComplexity?, PrivilegesRequired?, UserInteraction?, Scope?, ConfidentialityImpact?, IntegrityImpact?, AvailabilityImpact?, AccessVector?, AccessComplexity?, Authentication?, AttackRequirements?, VulnerableSystemConfidentialityImpact?, VulnerableSystemIntegrityImpact?, VulnerableSystemAvailabilityImpact?, SubsequentSystemConfidentialityImpact?, SubsequentSystemIntegrityImpact?, SubsequentSystemAvailabilityImpact?, SupplementalMetrics?.
- **Weakness** — Id, EvidencePath, Contributor?, MetricType?, Language?, OriginalValue, CweId?.
- **Reference** — Id, Url, Contributor?.
- **ReferenceTag** — Id, Tag.
- **Configuration** — Id, EvidencePath, Operator?, Negate?.
- **ConfigurationNode** — Id, EvidencePath, ParentNodeId?, Operator?, Negate?.
- **CpeMatch** — Id, EvidencePath, Criteria, MatchCriteriaId?, Vulnerable?, VersionStartIncluding?, VersionStartExcluding?, VersionEndIncluding?, VersionEndExcluding?, Part?, Vendor?, Product?, Version?, Update?, Edition?, Language?, TargetSoftware?, TargetHardware?, SoftwareEdition?, Other?.
- **AffectedProduct** — Id, EvidencePath, Contributor?, Vendor?, Product?, PackageName?, CollectionUrl?, DefaultStatus?.
- **AffectedVersion** — Id, EvidencePath, Version?, VersionType?, LessThan?, LessThanOrEqual?, Status?.
- **AffectedVersionChange** — Id, EvidencePath, AtVersion?, Status?.
- **SnapshotMetadata** — Id, LastModifiedUtc?.
- **CveTag** — Id, EvidencePath, Contributor?, Tag.
- **SsvcAssessment** — Id, EvidencePath, Contributor?, AssessmentVersion?, AssessedAtUtc?, Role?, Exploitation?, Automatable?, TechnicalImpact?.

## Execution and performance

NormalizedIntelligenceController validates input and sends a dedicated MediatR query. Each handler calls INormalizedIntelligenceRepository. NormalizedEvidenceSelection centralizes raw evidence identity and latest selection using a correlated anti-existence check. The repository projects no-tracking queries to dedicated DTOs. There are no parallel DbContext calls. Structured logs include query name, total elapsed milliseconds and cancellation state without payloads or credentials.

| Request | Estimated EF commands, excluding retries | Strategy |
|---|---:|---|
| Category or snapshot page | 1–2 | Count first, then page or existence check for empty selections. A page beyond a nonempty result needs only the count. One chain of projected children per nested category. |
| Overview | 2–3 | Provider totals, structured source availability, then one grouped UNION ALL of normalized ownership and category keys joined to selected evidence. No historical entity lists are materialized. |
| Single evidence | 1–8 | Metadata and correlated counts first. One projected query for each nonempty root category, never one per row. |

Counts are estimates from code and offline SQL inspection under the existing single-query EF configuration. No live command or latency measurement was made. Snapshot counts use correlated subqueries inside the projection. Overview aggregate costs depend on PostgreSQL's plan. Verify actual plans on an isolated database before scaling. EF projections were chosen over the write-oriented SnapshotReader, which expects an active transaction and attaches all 13 entity types for comparison. Single evidence reads trade up to eight sequential commands for skipping empty categories and avoiding that tracking and transaction path.

Read operations do not provide a cross-command point-in-time guarantee. Concurrent changes may be visible between count and page queries. Single-evidence details intentionally return all rows for that one ID. Trees deeper than 25 or disconnected cycles fail through sanitized error handling rather than returning misleading partial relationships. Phase 3B limits depth to 20. No contributor selection, source fusion, applicability inference, priority calculation or risk scoring occurs.

## Verification

Each checkpoint built with zero warnings and errors. Final local commands from the project root used a separate output directory.

```powershell
dotnet build ThreatusionProj.sln --no-restore -p:DebugType=None -p:OutputPath=bin/phase3d/
dotnet test tests/ThreatusionProj.Tests/ThreatusionProj.Tests.csproj --no-restore -p:DebugType=None -p:OutputPath=bin/phase3d/
```

42 passed, zero failed, two skipped out of 44. Seven new tests use local Kestrel, Swagger, MediatR, EF InMemory synthetic fixtures and offline Npgsql ToQueryString. They exercise all ten routes, 24 total GET/POST registrations, NVD and unmatched CISA evidence, linked identity, ties, explicit filters, history, latest without normalized rows, coverage, empty selections, invalid bounds and ownership, hierarchy, pagination, multiple contributors, SSVC, cancellation and no change tracking. Synthetic evidence stores deliberately invalid payload text. Offline translation checks cover the category projections, paginated nested queries, history and aggregate. They check for raw payload and locking SQL and verify isolation of the CVSS projection and omission of the reference digest.

No isolated PostgreSQL installation was detected. PostgresNormalizationTests.ConcurrentCommitsAndReplay and FailureAfterSaveRollsBackSnapshot were skipped. Neither PostgreSQL execution nor shared Supabase reads or writes occurred. No latency or rollback issue is declared resolved.

## Manual verification after approval

Use the actual local Development port if different. These commands illustrate requests using the supplied IDs. No database response values are assumed.

```powershell
$base = "http://localhost:5000/api"
curl.exe -sS "$base/vulnerabilities/CVE-2026-104931/cvss?sourceCode=NVD&sourceRecordId=1"
curl.exe -sS "$base/vulnerabilities/CVE-2026-104931/weaknesses?latestOnly=false&pageNumber=1&pageSize=20"
curl.exe -sS "$base/vulnerabilities/CVE-2026-104931/references?sourceRecordId=1"
curl.exe -sS "$base/vulnerabilities/CVE-2026-104931/affected-products?sourceCode=NVD"
curl.exe -sS "$base/vulnerabilities/CVE-2026-104931/configurations?sourceRecordId=1"
curl.exe -sS "$base/vulnerabilities/CVE-2026-104931/tags?sourceCode=NVD"
curl.exe -sS "$base/vulnerabilities/CVE-2026-104931/ssvc?latestOnly=false"
curl.exe -sS "$base/vulnerabilities/CVE-2026-104931/snapshots?pageNumber=1&pageSize=20"
curl.exe -sS "$base/vulnerabilities/CVE-2026-104931/normalized"
curl.exe -sS "$base/evidence/1/normalized"
curl.exe -sS "$base/vulnerabilities/CVE-2026-121473/normalized?sourceRecordId=3"
curl.exe -sS "$base/vulnerabilities/CVE-2026-121473/cvss?sourceCode=NVD&latestOnly=true"
curl.exe -sS "$base/evidence/3/normalized"
curl.exe -sS "$base/vulnerabilities/CVE-2026-156442/normalized?sourceCode=CISA_KEV"
curl.exe -sS "$base/vulnerabilities/CVE-2026-156442/affected-products?sourceRecordId=443"
curl.exe -sS "$base/vulnerabilities/CVE-2026-156442/weaknesses?sourceCode=CISA_KEV&sourceRecordId=443"
curl.exe -sS "$base/evidence/443/normalized"
```

## File inventory

Created files include this report and the following C# files.

- Application/DTOs/Normalized/CvssMetricDto.cs
- Application/DTOs/Normalized/WeaknessDto.cs
- Application/DTOs/Normalized/ReferenceDto.cs
- Application/DTOs/Normalized/ReferenceTagDto.cs
- Application/DTOs/Normalized/ConfigurationDto.cs
- Application/DTOs/Normalized/ConfigurationNodeDto.cs
- Application/DTOs/Normalized/CpeMatchDto.cs
- Application/DTOs/Normalized/AffectedProductDto.cs
- Application/DTOs/Normalized/AffectedVersionDto.cs
- Application/DTOs/Normalized/AffectedVersionChangeDto.cs
- Application/DTOs/Normalized/SnapshotMetadataDto.cs
- Application/DTOs/Normalized/CveTagDto.cs
- Application/DTOs/Normalized/SsvcAssessmentDto.cs
- Application/DTOs/Normalized/ProvenanceDto.cs
- Application/DTOs/Normalized/NormalizedPage.cs
- Application/DTOs/Normalized/EvidenceSelection.cs
- Application/DTOs/Normalized/NormalizedCountsDto.cs
- Application/DTOs/Normalized/SnapshotDto.cs
- Application/DTOs/Normalized/SourceCoverageDto.cs
- Application/DTOs/Normalized/OverviewDto.cs
- Application/DTOs/Normalized/DetailsDto.cs
- Application/Interfaces/Repositories/INormalizedIntelligenceRepository.cs
- Infrastructure/Repositories/NormalizedEvidenceSelection.cs
- Infrastructure/Repositories/NormalizedIntelligenceRepository.cs
- Application/Features/Normalized/Queries/GetNormalizedCvssQuery.cs
- Application/Features/Normalized/Queries/GetNormalizedCvssQueryHandler.cs
- Application/Features/Normalized/Queries/GetNormalizedWeaknessesQuery.cs
- Application/Features/Normalized/Queries/GetNormalizedWeaknessesQueryHandler.cs
- Application/Features/Normalized/Queries/GetNormalizedReferencesQuery.cs
- Application/Features/Normalized/Queries/GetNormalizedReferencesQueryHandler.cs
- Application/Features/Normalized/Queries/GetNormalizedAffectedProductsQuery.cs
- Application/Features/Normalized/Queries/GetNormalizedAffectedProductsQueryHandler.cs
- Application/Features/Normalized/Queries/GetNormalizedConfigurationsQuery.cs
- Application/Features/Normalized/Queries/GetNormalizedConfigurationsQueryHandler.cs
- Application/Features/Normalized/Queries/GetNormalizedTagsQuery.cs
- Application/Features/Normalized/Queries/GetNormalizedTagsQueryHandler.cs
- Application/Features/Normalized/Queries/GetNormalizedSsvcQuery.cs
- Application/Features/Normalized/Queries/GetNormalizedSsvcQueryHandler.cs
- Application/Features/Normalized/Queries/GetNormalizedSnapshotsQuery.cs
- Application/Features/Normalized/Queries/GetNormalizedSnapshotsQueryHandler.cs
- Application/Features/Normalized/Queries/GetNormalizedOverviewQuery.cs
- Application/Features/Normalized/Queries/GetNormalizedOverviewQueryHandler.cs
- Application/Features/Normalized/Queries/GetNormalizedDetailsQuery.cs
- Application/Features/Normalized/Queries/GetNormalizedDetailsQueryHandler.cs
- Controllers/NormalizedIntelligenceController.cs
- WebApi/NormalizedReadOperationFilter.cs
- tests/ThreatusionProj.Tests/NormalizedReadTests.cs

Modified Infrastructure/DependencyInjection.cs for scoped repository registration and WebApi/DependencyInjection.cs for the Swagger filter. MediatR uses the existing assembly scanning. No files deleted, package changes, secrets edits, schema changes or migrations. The existing controllers, import pipelines and normalization write path were left intact.
