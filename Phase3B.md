# Phase 3B — Single-evidence normalization

## Entry point and ownership

Resolve INormalizationService in a DI scope. Pass NormalizeAsync an existing SourceRecord loaded by ISourceRecordRepository.GetAsync with ThreatSource and the caller's CancellationToken. The provider code drives selection. Missing navigation or unknown provider returns UnsupportedProvider. No command handler, public route, background job, import hook or HTTP dependency was added.

NormalizationService selects one stateless ISourceNormalizationParser, collects a NormalizationBatch of existing entities, checks references and invokes INormalizationRepository. NormalizationResultDto identifies the snapshot, provider and external ID. Extracted and Persisted dictionaries use CLR entity names. Missing keys mean zero. Persisted is populated only on confirmed Committed. AlreadyNormalized has no new inserts. NoData means an empty supported projection with no stored rows. Warnings are separate from status. Conflict, DigestCollision and Failed require inspection. A lost commit acknowledgement followed by an exact retry can report AlreadyNormalized. Counts then describe the confirmed retry only.

## Mapping

Import code stores cve.Clone().GetRawText() via the NVD record and item.GetRawText() for KEV. Inspection used client and import source plus synthetic fixtures. No production payloads were accessed.

| Individual object field | Destination and behavior |
|---|---|
| NVD lastModified | VulnerabilitySnapshotMetadata.LastModifiedUtc |
| metrics.cvssMetricV2, V30, V31, V40 | VulnerabilityCvssMetric per array occurrence. Family supplies version when omitted. Explicit mismatches warn and skip. source and type supply contributor and metric type. cvssData supplies vectorString, baseScore, baseSeverity, accessVector, accessComplexity, authentication, attackVector, attackComplexity, privilegesRequired, userInteraction, scope, CIA impacts and attackRequirements. Outer baseSeverity fallback covers v2. Outer impactScore and exploitabilityScore take precedence over nested fields. |
| v4 vuln/sub Confidentiality, Integrity and Availability impacts | Corresponding vulnerable and subsequent system impact columns. Supplemental safety, automatable, recovery, value density, response effort, provider urgency and explicit supplementalMetrics go to JSONB. |
| weaknesses[].description[] | VulnerabilityWeakness original value and language with enclosing source and type. Only positive canonical CWE-n syntax fills CweId. No external classification lookup. NVD placeholders stay intact. |
| references[] and tags[] | VulnerabilityReference exact URL and nullable source, VulnerabilityReferenceTag ordinal tag union per URL and contributor. |
| configurations[], nodes[], children[], cpeMatch[] | VulnerabilityConfiguration and recursive VulnerabilityConfigurationNode preserve operator and negate. VulnerabilityCpeMatch stores criteria, match ID, nullable vulnerable flag, all four inclusive/exclusive boundaries and 11 formatted CPE components. Escaped delimiters remain within components. Escaped wildcard and dash markers remain distinguishable. Structural parsing is not full CPE grammar validation. No product inference or applicability evaluation. |
| affected[].affectedData[] | VulnerabilityAffectedProduct with enclosing source, vendor, product, packageName, collectionURL and defaultStatus. versions[] → VulnerabilityAffectedVersion with original version, versionType, lessThan, lessThanOrEqual and status. changes[] → VulnerabilityAffectedVersionChange with at and status. No range comparison. |
| cveTags[].tags[] | VulnerabilityCveTag with sourceIdentifier or source |
| metrics.ssvcV203[].ssvcData | VulnerabilitySsvcAssessment with outer source, version, timestamp, role and Exploitation, Automatable and Technical Impact options or direct fields. No scoring. |
| KEV vendorProject and product | One VulnerabilityAffectedProduct at the object root if either value exists. No version, default status or contributor inference. |
| KEV cwes[] | One VulnerabilityWeakness per occurrence under the same syntax rules. |

CisaKevEntry retains the KEV name, dates, description, required action, ransomware information, notes, catalog version and retrieval details. The engine does not rewrite it. External provider, raw snapshot and contributor stay distinct. All roots carry the supplied SourceRecordId. Children use owner navigations. No VulnerabilityId is required, assigned or changed.

## Replay and transactions

Paths use the requested JSONPath-style notation (for example $.configurations[0].nodes[0].cpeMatch[0]) instead of the earlier design document's suggested JSON Pointer. Array offsets include skipped positions. KEV product uses $. Metadata has a single snapshot key. Reference keys follow the two partial unique indexes. The original URL and contributor drive merging. A UTF-8 MD5 comparison mirrors the generated index for incoming and existing URLs. Different strings sharing the same digest and contributor return DigestCollision. UrlDigest is never assigned by the engine. PostgreSQL uniqueness remains the final guard.

Npgsql's execution strategy wraps a fresh DI scope and transaction per attempt. SELECT FOR UPDATE locks the individual SourceRecords row. The repository checks payload, hash, external ID and provider against storage. Retry reparses the locked payload to avoid reusing generated keys. Thirteen tracking queries filter each table through its snapshot relationship. This fixed query count favors exact verification over ingestion throughput. EF fixes up navigations. Comparison sorts scalar signatures including parent paths or exact reference identity, ignoring generated keys and normalizing timestamp precision, decimal scale and supplemental top-level JSON key order. All comparisons are scoped to one snapshot.

An exact existing projection returns AlreadyNormalized. Partial, extra or changed rows return Conflict. No deletes or automatic repairs. An entirely empty projection is checked again on replay because no status marker exists. New graphs use AddRange and one IUnitOfWork.SaveChangesAsync. A count mismatch exits without commit. Transaction disposal rolls back uncommitted changes. A competing writer using this engine waits for the same row. External writers bypassing the lock may trigger constraint failures. There is no global lock or distributed exactly-once guarantee.

## Error policy and limits

Missing optional fields stay null. Numeric scores must fit 0–10 with at most two significant fractional places. No score calculation. Missing timestamps stay null. Offset-free source times are interpreted as UTC. Invalid optional values, unsupported metric families, malformed arrays and unparsed CPE criteria generate bounded diagnostics where detected. Unrecognized optional fields remain in raw evidence. Warnings are capped at 100. No complete source-schema or vocabulary validation is attempted.

Malformed JSON, duplicate object keys, mismatched supplied identifiers, invalid roots, oversized persisted fields or exceeded limits fail the operation. Maximum payload is 4 million UTF-16 code units, JSON depth 64, CPE node depth 20 and extracted rows 50,000. Database string length checks conservatively count UTF-16 units. Cancellation propagates. Errors omit raw JSON, connection data and exception details. The caller should review warnings even on successful writes. Future parser changes can cause conflicts and require an explicit reconciliation policy.

## Files

Created under Application/Normalization — INormalizationRepository.cs, INormalizationService.cs, ISourceNormalizationParser.cs, NormalizationBatch.cs, NormalizationResultDto.cs, NormalizationService.cs, NormalizationStatus.cs.

Created under Infrastructure/Normalization — EvidenceField.cs, EvidenceParser.cs, CpeReader.cs, NvdNormalizationParser.cs, CisaKevNormalizationParser.cs, NormalizationRepository.cs.

Created under tests/ThreatusionProj.Tests — NormalizationParserTests.cs, NormalizationServiceTests.cs, LocalNormalizationRepository.cs, LocalPostgresFactAttribute.cs, PostgresNormalizationTests.cs.

Other additions include Properties/NormalizationTests.cs for internal comparison tests and Phase3B.md. Modified Application/DependencyInjection.cs and Infrastructure/DependencyInjection.cs only. No deletions or new packages.

## Verification

Each of checkpoints 1–3 built through dotnet test and passed 18 tests. Checkpoint 4 built ThreatusionProj.csproj with --no-restore -p:DebugType=None, zero warnings and zero errors. Final xUnit run using the same switches discovered 29 tests, 28 passed, zero failed and one skipped.

Parser fixtures cover all four score families, conflicting contributors, nulls and invalid scores, UTC conversion, weaknesses and special values, duplicate references and contributor separation, nested nodes and boundaries, escaped criteria and false flags, malformed CPE retention, affected versions and changes, tags, SSVC, KEV and deterministic paths. Service tests cover unsupported and malformed input, missing sections, cancellation, simulated persistence failure, historical isolation, nullable vulnerability, repeated and concurrent calls, empty results, partial state, simulated digest conflict and decimal scale. The local repository exercises production comparison and Npgsql model tracking without opening a connection. Its lock simulates serialization only.

No isolated PostgreSQL installation was detected. PostgresNormalizationTests.ConcurrentCommitsAndReplay was skipped. It requires a disposable, already migrated loopback database threatfusion_normalization_test on port 5432, user threatfusion_test, and explicit THREATFUSION_LOCAL_TEST=isolated. It creates local fixtures and leaves them in that disposable database. It checks concurrency, replay, generated digests, counts and nested relationships. Live SQL, rollback, retry and constraint behavior remain unverified. No Supabase access, migrations or live writes. Hashes matched for Application/Features, Controllers, Infrastructure/ExternalServices, Services, WebApi, Migrations and Entities C# files. Existing runtime endpoints were not exercised.

Before Phase 3C, run isolated PostgreSQL verification, add transaction fault injection, sample real sanitized payloads, and benchmark query costs. Define conflict review, checkpointing and throughput limits before authorizing historical processing. No backfill or automatic normalization is active.
