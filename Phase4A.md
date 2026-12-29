# Phase 4A — EPSS database foundation

## Architecture and changes

ThreatFusionDbContext maps the core evidence entities directly and discovers the 13 normalization configurations through ApplyConfigurationsFromAssembly. The new configuration uses that same discovery mechanism. Like VulnerabilitySnapshotMetadata, the score is a historical dependent with no BaseEntity, audit fields or soft deletion. The API, repositories, CQRS handlers, DI and ingestion paths are unchanged. No design deviations.

Created
- Entities/VulnerabilityEpssScore.cs
- Data/Configurations/VulnerabilityEpssScoreConfiguration.cs
- tests/ThreatusionProj.Tests/EpssModelTests.cs
- Phase4A.md

Modified Data/ThreatFusionDbContext.cs to add the VulnerabilityEpssScores DbSet. No files deleted. The pre-existing Rider workspace change is unrelated.

## Expected PostgreSQL schema

A future migration should add only VulnerabilityEpssScores and its constraints and indexes. All six columns are required.

| Property | CLR | PostgreSQL | Purpose |
| --- | --- | --- | --- |
| Id | long | bigint | Generated primary key |
| SourceRecordId | long | bigint | Unique FK to SourceRecords.Id, ON DELETE RESTRICT |
| CveId | string | character varying(50) | CVE lookup |
| ScoreDate | DateOnly | date | Provider observation date |
| EpssScore | decimal | numeric(12,10) | Estimated 30-day exploitation probability |
| Percentile | decimal | numeric(12,10) | Relative rank |
| SourceRecord | SourceRecord | No column | Required navigation |

EF Core 8 table configuration defines two inclusive checks covering all four bounds.

- CK_VulnerabilityEpssScores_EpssScore uses `"EpssScore" BETWEEN 0 AND 1`.
- CK_VulnerabilityEpssScores_Percentile uses `"Percentile" BETWEEN 0 AND 1`.

The unique SourceRecordId index permits at most one score per source record. A referenced record cannot be deleted while the score exists. The non-unique (CveId, ScoreDate) index supports CVE history, including same-day corrections. Its leading column supports CVE lookup without a separate CveId index. Individual non-unique indexes cover ScoreDate, EpssScore and Percentile.

## History and Phase 4B responsibilities

Register EPSS (Exploit Prediction Scoring System, https://api.first.org/data/v1/epss) through ingestion. No provider was seeded. Resolve the provider by code and verify the source record's ThreatSourceId matches that provider. Before saving, validate that the canonical CveId equals SourceRecord.ExternalRecordId and reject mismatches. Neither cross-table rule is enforced by these constraints.

Store each individual CVE observation as its own raw SourceRecord and linked score. Keep PayloadJson, PayloadHash, RetrievedAtUtc, ThreatSourceId and nullable VulnerabilityId on SourceRecord. EPSS-only evidence needs no artificial vulnerability. Append new records for new dates and corrections. Preserve previous rows. The FK does not require every EPSS source record to have a score or prevent updates, so ingestion must save the pair together and preserve history.

Future latest selection per CVE orders by ScoreDate descending, then SourceRecord.RetrievedAtUtc descending, then SourceRecordId descending. No query was implemented.

## Offline verification

- `dotnet build ThreatusionProj.sln --no-restore -p:DebugType=None` succeeded with zero warnings and zero errors.
- The solution includes only the API. Ran `dotnet test tests/ThreatusionProj.Tests/ThreatusionProj.Tests.csproj --no-restore -p:DebugType=None` separately. Of 59 tests, 57 passed, 0 failed and 2 skipped.
- PostgresNormalizationTests.ConcurrentCommitsAndReplay and FailureAfterSaveRollsBackSnapshot require a disposable local Phase 3A database and writes. The isolated test flag was disabled for this offline run.
- Three new tests inspect Npgsql design-time metadata for registration, table, key, required columns, date and numeric mappings, checks, relationship, delete behavior, indexes, all 18 prior entities and nullable SourceRecord.VulnerabilityId. PostgreSQL enforcement remains untested. The 24 existing Swagger operations have no route or contract changes. Swagger was not recounted at runtime.

## Review and next steps

No migration was generated or applied. Existing migrations and the snapshot remain untouched. The model change is intentionally pending. No Supabase connection or database writes occurred.

After review, generate a migration for ThreatFusionDbContext in Migrations/PostgreSql. Inspect Up, Down, the snapshot and SQL for unrelated changes or seed data. In a separate authorized phase, verify boundaries, invalid values, duplicate source rejection, same-day corrections, optional vulnerability linkage and restricted deletion on disposable PostgreSQL before shared deployment.
