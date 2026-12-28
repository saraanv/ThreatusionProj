# Phase 3D — SSVC option parsing and proposed repair

## Finding

For CVE-2026-104931, NVD SourceRecord 1, the owner observed three null columns in VulnerabilitySsvcAssessments and the same nulls in the SSVC GET response. The defect is reproducible with the supplied JSON structure. The actual shared raw payload was not queried. The read-only preview must confirm its exact content before approval.

EvidenceField uses case-sensitive JsonElement.TryGetProperty. NvdNormalizationParser read exploitation, automatable and technicalImpact directly from ssvcData, but inside options it only looked for Exploitation, Automatable and Technical Impact. The prior test used those title-case labels. Thus lower camel case inside the options array was missed while the version, role and contributor still caused an assessment to be saved. The [NVD SSVC 2.0.3 schema](https://csrc.nist.gov/schema/nvd/api/2.0/ssvc-v2.0.3.json) defines options as an array of objects with variable keys. The regression fixture represents the reported shape with a synthetic timestamp for UTC testing.

## Correction and data flow

For each metrics.ssvcV203 occurrence the parser reads the existing direct fields and both known option spellings. Option order is irrelevant. A single distinct valid string is preserved exactly. Repeated identical values warn. Distinct conflicting values warn and leave that field null. Missing fields stay null. Malformed arrays, non-object entries, non-text values, blank strings, NULs and overlength values are handled without substituting a decision. A malformed occurrence does not erase another valid occurrence. Duplicate keys inside the same JSON object still trigger EvidenceParser's existing evidence-level validation. Unknown option names remain in raw evidence.

Each VulnerabilitySsvcAssessment retains SourceRecordId, EvidencePath, contributor, version, role and timestamp. NormalizationBatch carries the entity unchanged. NormalizationRepository compares mapped scalar properties, then only saves new projections through AddRange and the Unit of Work. All three decision columns are nullable strings of length 100. SnapshotReader reads the assessment by SourceRecordId. NormalizedIntelligenceRepository.Ssvc projects each column directly to the response DTO. No mapping or schema change was necessary. The parser does not modify the source JSON or hash.

An old persisted row with missing decisions differs from corrected extraction. Normalization still returns Conflict. Replaying a POST is not a repair mechanism.

## Verification

Before changing the parser, ReportedOptions failed with (null, null, null) against the expected ("none", "no", "partial"). After the change all 12 new tests passed. They cover reported and reordered options, title-case aliases, multiple contributors, absent/empty/null options, malformed structures, duplicate values, conflicting values, direct values, provenance and UTC timestamps. The round-trip test saves to EF InMemory, clears tracking, reloads the columns, queries the normalized read DTO, and checks the production comparison using offline Npgsql metadata. It confirms a stale row still conflicts.

Final solution build had 0 warnings and 0 errors. Full suite had 54 passed, 0 failed, 2 skipped, 56 total. Swagger registration tests retained all 24 operations. The two guarded PostgreSQL tests ConcurrentCommitsAndReplay and FailureAfterSaveRollsBackSnapshot were skipped because no isolated PostgreSQL installation was detected. No PostgreSQL execution of the scripts or Supabase verification occurred. Phase 3C latency and concurrency issues remain open.

```powershell
dotnet build ThreatusionProj.sln --no-restore -p:DebugType=None -p:OutputPath=bin/ssvcfix/
dotnet test tests/ThreatusionProj.Tests/ThreatusionProj.Tests.csproj --no-restore -p:DebugType=None -p:OutputPath=bin/ssvcfix/ --filter FullyQualifiedName~SsvcRegressionTests
dotnet test tests/ThreatusionProj.Tests/ThreatusionProj.Tests.csproj --no-restore -p:DebugType=None -p:OutputPath=bin/ssvcfix/
```

## Database review and manual verification

The three standalone PostgreSQL scripts are outside EF migrations. They use PostgreSQL 12+ materialized CTEs with built-in JSON functions. Run previews separately. Do not execute the repair without explicit approval. Use a disposable PostgreSQL environment for validation before deployment.

1. [Preview record 1](Sql/Ssvc/preview-1.sql) in a read-only session. Confirm sid, cve, assessment ID, original_hash, exact path, source contributor, version, role, old values, proposed values and decision. The zero-based path is reconstructed with array ordinality minus one. For the reported assessment, verify contributor 134c704f-9b21-4f2e-91b3-4a467353bcc0, version 2.0.3 and role CISA Coordinator. Stop if unexpected candidates appear or the raw values differ from the expected decisions.
2. [Preview other NVD evidence](Sql/Ssvc/preview-others.sql) separately. It excludes record 1 and can scan many records. No other-record update is included.
3. [Repair record 1](Sql/Ssvc/repair-1.sql) is for separate review and explicit approval only. It recomputes proposed values at execution, locks the targeted source and provider, and only updates eligible assessment rows for the exact ID, CVE, provider and path. COALESCE fills nulls only. Old-value and metadata predicates protect against concurrent changes. It never writes to SourceRecords, changes associations, creates rows or deletes anything. It targets all eligible SSVC paths within this one snapshot. Identical repeated values are flagged but unambiguous. Conflicting values, duplicate keys, malformed options and mismatched non-null decisions block the entire affected row. Missing decisions are never invented. The SQL uses a conservative 100-byte text bound. Invalid JSON aborts the statement. A lock timeout or SQL error requires rollback. No data correction is implied by a zero-row result.
4. After approved execution, inspect RETURNING and the final verification SELECT. Compare the hash, IDs and metadata against the preview. Rerun preview-1.sql. Expect no remaining eligible gaps on unchanged evidence. Fully populated rows disappear from the preview. If other normalized differences remain, the normal conflict check will still reject them.

Exact optional psql preview commands from the project root using an already configured read-only connection:

```powershell
psql -X -v ON_ERROR_STOP=1 -f .\Sql\Ssvc\preview-1.sql
psql -X -v ON_ERROR_STOP=1 -f .\Sql\Ssvc\preview-others.sql
```

For manual GET verification after approval, use the actual local Development port in place of 5000 if needed.

```powershell
curl.exe -sS "http://localhost:5000/api/vulnerabilities/CVE-2026-104931/ssvc?sourceCode=NVD&sourceRecordId=1"
curl.exe -sS "http://localhost:5000/api/evidence/1/normalized"
```

Only if confirmed by the original evidence, expect exploitation = none, automatable = no and technicalImpact = partial. These are fixture expectations, not an observed post-repair response.

## Files

Modified Infrastructure/Normalization/NvdNormalizationParser.cs only. Created tests/ThreatusionProj.Tests/SsvcRegressionTests.cs, Sql/Ssvc/preview-1.sql, Sql/Ssvc/preview-others.sql, Sql/Ssvc/repair-1.sql and Phase3D-SSVC-Fix.md. No deletions, package changes, migrations, credential edits or endpoint changes.
