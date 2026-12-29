# Phase 5C — Evidence selection and feature extraction

## Design decisions recorded before implementation

No change to the approved scoring or persistence design. This phase implements the reader and pure preparation boundary only. The caller supplies the cutoff and owns access authorization. Observed mode evaluates the current snapshot with a retrieval bound and cannot certify historic visibility. Reconstruction ignores mutable links and current normalized rows.

Use a dedicated v1 NVD metric reader to preserve malformed alternatives and field-level reasons without generating normalization entities or parsing unrelated affected products. Follow EvidenceField's UTC convention for offsetless NVD timestamps. Reuse EpssObservation and CveIdValidator. All contributors start at equal authority. Block tied incompatible winning values. Preserve positive KEV evidence but withhold a single disputed listing date. Fail explicitly above 2,048 records, 4,000,000 characters per payload, 16,000,000 total characters or 8,192 normalized metric rows. Bound individual raw metric collections as well. These are engineering limits subject to measurement.

## 1. Executive summary

Phase 5C prepares one detached vector per canonical CVE and explicit UTC cutoff. The only continuous outputs are nullable C and E. A verified historical KEV observation yields true, while local absence yields null. The reader and pure function are independently callable. No assessment is created.

## 2. Existing implementation analysis

Phase5A-DataFusionArchitecture.md and its amendment define the clocks and eligibility rules. Phase5B1-FusionPersistenceModel.md and Phase5B2-FusionPersistenceMigration.md describe future storage. FusionAssessment and FusionAssessmentEvidence remain untouched. Their presence does not imply a write path. Phase4D.md and Phase4D-TargetedNvdImport.md explain nullable EPSS links and replay.

- SourceRecord stores individual JSON text, digest, provider FK, external identity, optional NVD FK and retrieval. ThreatSource.IsEnabled is mutable. Vulnerability has two deletion indicators. Neither its current summary nor CisaKevEntry can reconstruct a past record.
- Infrastructure/Repositories/NormalizedEvidenceSelection.cs and NormalizedIntelligenceRepository.cs admit external or linked identity and retrieval-based latest selection. SourceRecordRepository also handles mutable correlation. EpssReadRepository orders by day, retrieval and ID, but its global latest flag can see later evidence. None is a cutoff-scoped input set.
- VulnerabilitySnapshotMetadata, VulnerabilityCvssMetric and VulnerabilityEpssScore supply optional observed comparisons. Infrastructure/Normalization/NvdNormalizationParser.cs and EvidenceField.cs establish paths, family names, decimal precision and offsetless UTC handling. CisaKevNormalizationParser extracts products and weaknesses without membership. Application/DTOs/Epss/EpssObservation.cs validates raw dates and probabilities. ProvenanceDto alone lacks effective precision, validation results and metric choices.
- Application registration scans MediatR and registers services. Infrastructure registration supplies scoped repository ports. Data/DependencyInjection.cs enables Npgsql retries. Phase 5C adds a scoped reader there in the infrastructure module and a stateless function requiring no service registration. Existing UnifiedIntelligenceTests, EpssReadTranslationTests and FusionModelTests provide regression coverage.

## 3. Files created and modified

New files are Application/Fusion/{FusionContracts,FusionExtractor,NvdMetrics,FusionPreparer}.cs, Application/Interfaces/Repositories/IFusionEvidenceReader.cs, Infrastructure/Repositories/FusionEvidenceReader.cs, tests/ThreatusionProj.Tests/{FusionPreparationTests,FusionEvidenceReaderTests}.cs and this report. Infrastructure/DependencyInjection.cs adds the scoped binding. No existing model or parser was edited.

## 4. Component responsibilities

IFusionEvidenceReader.ReadAsync loads bounded detached inputs. FusionExtractor checks integrity, identity, raw schema, time and provider-specific details. NvdMetrics compares and orders base metrics. FusionPreparer.Prepare resolves provider representatives and builds eligibility, provenance and continuous coverage. The consumer passes the same immutable request through the reader and preparation boundary.

```csharp
var request = new FusionRequest(cveId, cutoffUtc, FusionMode.Observed);
var input = await reader.ReadAsync(request, cancellationToken);
var features = FusionPreparer.Prepare(input, new FreshnessPolicy(), cancellationToken);
```

## 5. Evidence reader design

Scope starts at SourceRecords with exact canonical ExternalRecordId, supported provider code and inclusive retrieval predicate. A provider join supplies identity. No Vulnerability row is required. Observed mode projects link identity and checks the requested NVD target for either deletion marker even if the record is unlinked. Reconstruction omits current link values and child reads. Enabled state is never a filter. The result carries no DbContext, lazy navigation or tracked entity.

## 6. Input and output contracts

FusionRequest trims and uppercases input with invariant casing, applies CveIdValidator, requires UTC offset zero and truncates to microseconds. FusionInput contains immutable EvidenceCandidate records with raw JSON, stored digest, IDs, timestamps, visibility and optional StoredMetric, StoredEpss and StoredSnapshot comparisons. A caller constructing inputs directly must ensure the provider ID/code mapping comes from a trusted source.

PreparedFeatures returns the request, freshness policy, original representative values, C, E, listing state, coverage out of two, ordered ProviderFeature summaries, ordered CandidateDecision records and limitations. RepresentativeId links to RecordId. **Consume C and E for continuous use.** A representative may be stale, disputed or unavailable. Raw fields are audit context and can remain populated when a signal is null. The output excludes payload text. Immutable arrays support stable enumeration. Compare by content, not array backing identity.

## 7. Diagrams

```mermaid
flowchart LR
  Caller --> Port[IFusionEvidenceReader]
  Port --> Reader[FusionEvidenceReader]
  Reader --> DB[(Local retained evidence)]
  Reader --> Input[FusionInput]
  Input --> Core[FusionPreparer]
  Core --> Extract[FusionExtractor]
  Extract --> Nvd[NvdMetrics]
  Extract --> Epss[EpssObservation]
  Core --> Output[PreparedFeatures]
```

```mermaid
flowchart TD
  A[Canonical CVE and UTC cutoff] --> B[Scoped size query]
  B -->|Over budget| Fail[Explicit failure]
  B -->|Within budget| C[Raw candidates]
  C -->|Observed| D[Batch typed comparisons]
  C -->|Reconstruction| E[Verify digest and identity]
  D --> E
  E --> F[Provider times and raw values]
  F --> G[Resolve winners and ties]
  E -->|Rejected| H[Retain exclusion reasons]
  G --> I[Nullable signals and listing]
  H --> J[Candidate trace]
  I --> J
```

## 8. Identity and integrity

UTF-8 bytes of the exact string feed SHA-256 before parsing. Uppercase hexadecimal comparison distinguishes Missing, Malformed, Mismatch and Valid. A valid digest verifies consistency with storage, without authenticating the publisher. Early rejection preserves evidence identity, digest status and reason. Later validation stages are skipped. Parsed indicates successful root and raw identity parsing, independent of metric validity. Duplicate JSON keys, envelopes and unrecognized shapes are rejected. Raw identities compare ordinally ignoring case. Stored identities are canonical. Observed contradictory linked CVEs, foreign typed owners, wrong child providers and normalized EPSS identity disagreement are blocked. Independent EPSS and KEV candidates survive NVD deletion.

## 9. Temporal selection

Filter retrieved time before counts, limits or reasons, including a defensive filter in the pure function. UTC timestamps use ten-tick units. Date-only observations retain DateOnly and integer UTC day ages. No precise time is invented. NVD requires parseable publication and modification and publication ≤ modification ≤ retrieval ≤ cutoff. Date-only effective days must be no later than retrieval or cutoff day. Invalid or unorderable candidates remain excluded with reasons. No post-cutoff retrieval enters the vector.

NVD orders by modification, retrieval and record ID descending. EPSS orders by score day, retrieval and ID descending. KEV orders by retrieval and ID descending. Rank temporally admissible candidates before testing feature eligibility. An orderable winner with absent normalization, missing score or invalid numeric value blocks use without falling back. Records that cannot be trusted or ordered cannot establish a winning time.

## 10. Provider-specific extraction

- **NVD** reads published and lastModified, then cvssMetricV40, V31, V30 and V2 families under metrics. Match the family to the declared version when present. Rank valid base candidates by 4.0, 3.1, 3.0, 2.0 then Primary, Secondary, unspecified. Equal contributor authority precedes ordinal contributor and path ordering. Distinct scores among top peers block C. Stored metric path, version, contributor, type, decimal base, severity and vector must agree. Check snapshot modification when present. Snapshot metadata alone cannot qualify a metric. Range scaling does not harmonize versions.
- **EPSS** reuses EpssObservation for cve, date, epss and percentile, including invariant numeric strings and at most ten fractional digits. Check the observed child identity, day and both decimals. Percentile remains context.
- **KEV** reads cveID and dateAdded directly from the individual entry. Retain vendorProject, product and knownRansomwareCampaignUse with paths. DateAdded records listing, not exploitation onset. Positive observations survive aging. Silence establishes neither current membership nor removal.

## 11. Signal normalization

C = valid decimal base / 10. E = valid decimal EPSS probability. Both are in [0,1]. Zero is present. Null means no eligible continuous input. ContinuousCoverage counts eligible inputs from zero through two. ListedByCutoff is independently true or null. No weighting, classification or priority override runs.

## 12. Availability and freshness

Provider count measures presence. Integrity, Parsed, Normalized, TemporalEligible, State, Eligible, Disposition and Reasons separate the validation stages. Normalized is null when not compared, false for an absent required representation and true when present, with mismatches separately indicated. Missing covers absent continuous evidence or absent metrics. Unknown covers local KEV silence. Unavailable includes missing required normalization or suppressed NVD. Invalid covers malformed or inadmissible data. Stale, Conflicting and Valid identify the remaining outcomes.

FreshnessPolicy defaults to a maximum EPSS age of seven UTC days inclusive and review after 90 elapsed retrieval days for NVD and KEV. EffectiveAge or EffectiveAgeDays describes provider time. RetrievalAge describes storage time. Neither old retrieval nor disabled ingestion proves an outage. Flags can coexist with conflicts and missing rows.

## 13. Conflict detection and reason codes

| Codes | Effect |
|---|---|
| HashMissing, HashMalformed, HashMismatch | Integrity exclusion |
| ExternalIdentityMismatch, RawIdentityMismatch, ProviderMismatch, LinkMismatch, DeletedNvd | Identity or visibility exclusion |
| ChildProviderMismatch, ChildIdentityMismatch, SnapshotMismatch, MetricMismatch, EpssMismatch | Block affected observed evidence |
| InvalidJson, UnsupportedSchema, UnsupportedVersion, MissingOrInvalidChronology, InvalidChronology | Parsing or temporal limitations, with unsupported families flagged independently |
| InvalidMetricSchema, InvalidMetricType, InvalidBaseScore, InvalidCvss, NoCvss, InvalidProbability, MissingNormalization | Metric or feature validation |
| EqualAuthorityConflict, RevisionConflict, SimultaneousEpssConflict | Block the affected continuous input |
| ListingDateConflict | Keep historical positive, withhold unified date |
| OldRetrieval, StaleEpss | Review or exclude under freshness policy |
| LowerPrecedence, LowerMetricPrecedence | Preserve alternatives |
| NoLocalEvidence, NoAdmissibleObservation | No representative available |

Equal modification NVD peers compare publication and metric content ignoring array positions. Same-day EPSS corrections supersede earlier retrievals. Tied day and retrieval with unequal score or percentile are disputed. A high base and low probability do not conflict. Reason lists are distinct and ordinally sorted.

## 14. Provenance and disposition

Candidate order is ascending SourceRecordId. Provider order is NVD, EPSS, CISA_KEV. Selected denotes an eligible representative, Alternate an admissible lower-ranked observation, Excluded an unusable observation and Disputed an unresolved conflict. A listing date dispute preserves the positive feature. Metrics have independent reasons and original paths, including lower-ranked choices. Row IDs and mismatched typed values are retained where compared. Candidate identities and hashes permit later source lookup. Missing providers have zero records and null representative IDs.

## 15. Observed and reconstruction semantics

Observed mode uses paired-v1 for CVSS and EPSS and raw-v1 for KEV. Reconstruction uses raw-v1 throughout. ApproximateRetrieval, HistoricalVisibilityUnknown and MutableStateIgnored warn that retrieval cannot prove commit visibility, past linkage or normalization readiness. These labels identify extraction conventions. Exact replay requires later archival of the executable and its dependencies. The caller must enforce authorization independently. No policy registry, current clock, historical access inference or automatic backfill is involved.

## 16. Queries, transactions and limits

Npgsql executes sequential no-tracking projections within repeatable read inside CreateExecutionStrategy().ExecuteAsync. Retries repeat the complete read with the same cutoff. A retried transaction can see a later commit. The transaction ends before pure preparation. InMemory bypasses the relational transaction for tests only.

One query projects candidate payload lengths with a 2,049-row sentinel. Empty results stop there. A second query loads bounded payloads. Observed mode adds three ID-set queries for metrics, EPSS and metadata. The latter two have unique owner keys. The metric query takes 8,193 rows to detect overflow. There is no per-record query. PostgreSQL length counts characters, so the reader rechecks UTF-16 lengths after materialization. The engine repeats the payload guard. Raw metrics are limited to 8,192 per record. Oversized data raises InvalidDataException with FusionEvidenceLimitExceeded or FusionMetricLimitExceeded. Duplicate IDs fail as DuplicateRecordId. No partial vector is returned. Cancellation flows through the execution strategy, transaction, queries and preparation loops.

## 17. Synthetic worked examples

These are complete synthetic outputs from the test fixture builders. The identifier is illustrative. Scores, dates, source IDs, strings and hashes describe synthetic records only. Enum names are rendered as strings for readability. Expand each example for the complete vector.

<details>
<summary>1. All three providers. Base 9 gives C = 0.9, E = 0.6 and a verified listing.</summary>

```json
{
  "Request": {
    "CveId": "CVE-2021-44228",
    "Cutoff": "2026-06-10T12:00:00+00:00",
    "Mode": "Observed"
  },
  "Policy": {
    "EpssDays": 7,
    "NvdReviewDays": 90,
    "KevReviewDays": 90
  },
  "Cvss": {
    "Raw": {
      "Path": "$.metrics.cvssMetricV31[0]",
      "Version": "3.1",
      "Type": "Primary",
      "Contributor": "alpha",
      "BaseScore": 9,
      "Severity": "HIGH",
      "Vector": "synthetic"
    },
    "RowId": 10,
    "Reason": null,
    "Mismatch": null
  },
  "C": 0.9,
  "Epss": {
    "Score": 0.6,
    "Percentile": 0.85,
    "RowId": 22,
    "ScorePath": "$.epss",
    "PercentilePath": "$.percentile",
    "DatePath": "$.date"
  },
  "ScoreDate": "2026-06-09",
  "E": 0.6,
  "ListedByCutoff": true,
  "ListingDate": "2026-01-01",
  "ContinuousCoverage": 2,
  "Providers": [
    {
      "Code": "NVD",
      "RecordCount": 1,
      "State": "Valid",
      "Eligible": true,
      "RepresentativeId": 1,
      "Reasons": []
    },
    {
      "Code": "EPSS",
      "RecordCount": 1,
      "State": "Valid",
      "Eligible": true,
      "RepresentativeId": 2,
      "Reasons": []
    },
    {
      "Code": "CISA_KEV",
      "RecordCount": 1,
      "State": "Valid",
      "Eligible": true,
      "RepresentativeId": 3,
      "Reasons": []
    }
  ],
  "Candidates": [
    {
      "RecordId": 1,
      "SourceId": 1,
      "Code": "NVD",
      "ExternalId": "CVE-2021-44228",
      "RetrievedAtUtc": "2026-06-10T12:00:00+00:00",
      "PayloadHash": "948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF",
      "ComputedHash": "948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF",
      "Integrity": "Valid",
      "RetrievalAge": "00:00:00",
      "Extractor": "paired-v1",
      "Parsed": true,
      "TemporalEligible": true,
      "Normalized": true,
      "Published": "2025-01-01T00:00:00+00:00",
      "EffectiveAtUtc": "2026-06-05T00:00:00+00:00",
      "EffectiveDate": null,
      "EffectiveAge": "5.12:00:00",
      "EffectiveAgeDays": null,
      "Metrics": [
        {
          "Raw": {
            "Path": "$.metrics.cvssMetricV31[0]",
            "Version": "3.1",
            "Type": "Primary",
            "Contributor": "alpha",
            "BaseScore": 9,
            "Severity": "HIGH",
            "Vector": "synthetic"
          },
          "RowId": 10,
          "Reason": null,
          "Mismatch": null
        }
      ],
      "Cvss": {
        "Raw": {
          "Path": "$.metrics.cvssMetricV31[0]",
          "Version": "3.1",
          "Type": "Primary",
          "Contributor": "alpha",
          "BaseScore": 9,
          "Severity": "HIGH",
          "Vector": "synthetic"
        },
        "RowId": 10,
        "Reason": null,
        "Mismatch": null
      },
      "Epss": null,
      "Kev": null,
      "EpssMismatch": null,
      "Snapshot": {
        "RecordId": 1,
        "Id": 12,
        "Modified": "2026-06-05T00:00:00+00:00"
      },
      "State": "Valid",
      "Disposition": "Selected",
      "Reasons": []
    },
    {
      "RecordId": 2,
      "SourceId": 2,
      "Code": "EPSS",
      "ExternalId": "CVE-2021-44228",
      "RetrievedAtUtc": "2026-06-10T12:00:00+00:00",
      "PayloadHash": "4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245",
      "ComputedHash": "4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245",
      "Integrity": "Valid",
      "RetrievalAge": "00:00:00",
      "Extractor": "paired-v1",
      "Parsed": true,
      "TemporalEligible": true,
      "Normalized": true,
      "Published": null,
      "EffectiveAtUtc": null,
      "EffectiveDate": "2026-06-09",
      "EffectiveAge": null,
      "EffectiveAgeDays": 1,
      "Metrics": [],
      "Cvss": null,
      "Epss": {
        "Score": 0.6,
        "Percentile": 0.85,
        "RowId": 22,
        "ScorePath": "$.epss",
        "PercentilePath": "$.percentile",
        "DatePath": "$.date"
      },
      "Kev": null,
      "EpssMismatch": null,
      "Snapshot": null,
      "State": "Valid",
      "Disposition": "Selected",
      "Reasons": []
    },
    {
      "RecordId": 3,
      "SourceId": 3,
      "Code": "CISA_KEV",
      "ExternalId": "CVE-2021-44228",
      "RetrievedAtUtc": "2026-06-10T12:00:00+00:00",
      "PayloadHash": "47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D",
      "ComputedHash": "47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D",
      "Integrity": "Valid",
      "RetrievalAge": "00:00:00",
      "Extractor": "raw-v1",
      "Parsed": true,
      "TemporalEligible": true,
      "Normalized": null,
      "Published": null,
      "EffectiveAtUtc": null,
      "EffectiveDate": "2026-01-01",
      "EffectiveAge": null,
      "EffectiveAgeDays": 160,
      "Metrics": [],
      "Cvss": null,
      "Epss": null,
      "Kev": {
        "CveId": "CVE-2021-44228",
        "DateAdded": "2026-01-01",
        "Vendor": "Example",
        "Product": "Widget",
        "Ransomware": "Unknown",
        "DatePath": "$.dateAdded",
        "IdentityPath": "$.cveID",
        "VendorPath": "$.vendorProject",
        "ProductPath": "$.product",
        "RansomwarePath": "$.knownRansomwareCampaignUse"
      },
      "EpssMismatch": null,
      "Snapshot": null,
      "State": "Valid",
      "Disposition": "Selected",
      "Reasons": []
    }
  ],
  "Limitations": []
}
```

</details>

<details>
<summary>2. NVD and EPSS. Continuous coverage is two and listing status is unknown.</summary>

```json
{
  "Request": {
    "CveId": "CVE-2021-44228",
    "Cutoff": "2026-06-10T12:00:00+00:00",
    "Mode": "Observed"
  },
  "Policy": {
    "EpssDays": 7,
    "NvdReviewDays": 90,
    "KevReviewDays": 90
  },
  "Cvss": {
    "Raw": {
      "Path": "$.metrics.cvssMetricV31[0]",
      "Version": "3.1",
      "Type": "Primary",
      "Contributor": "alpha",
      "BaseScore": 9,
      "Severity": "HIGH",
      "Vector": "synthetic"
    },
    "RowId": 10,
    "Reason": null,
    "Mismatch": null
  },
  "C": 0.9,
  "Epss": {
    "Score": 0.6,
    "Percentile": 0.85,
    "RowId": 22,
    "ScorePath": "$.epss",
    "PercentilePath": "$.percentile",
    "DatePath": "$.date"
  },
  "ScoreDate": "2026-06-09",
  "E": 0.6,
  "ListedByCutoff": null,
  "ListingDate": null,
  "ContinuousCoverage": 2,
  "Providers": [
    {
      "Code": "NVD",
      "RecordCount": 1,
      "State": "Valid",
      "Eligible": true,
      "RepresentativeId": 1,
      "Reasons": []
    },
    {
      "Code": "EPSS",
      "RecordCount": 1,
      "State": "Valid",
      "Eligible": true,
      "RepresentativeId": 2,
      "Reasons": []
    },
    {
      "Code": "CISA_KEV",
      "RecordCount": 0,
      "State": "Unknown",
      "Eligible": false,
      "RepresentativeId": null,
      "Reasons": [
        "NoLocalEvidence"
      ]
    }
  ],
  "Candidates": [
    {
      "RecordId": 1,
      "SourceId": 1,
      "Code": "NVD",
      "ExternalId": "CVE-2021-44228",
      "RetrievedAtUtc": "2026-06-10T12:00:00+00:00",
      "PayloadHash": "948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF",
      "ComputedHash": "948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF",
      "Integrity": "Valid",
      "RetrievalAge": "00:00:00",
      "Extractor": "paired-v1",
      "Parsed": true,
      "TemporalEligible": true,
      "Normalized": true,
      "Published": "2025-01-01T00:00:00+00:00",
      "EffectiveAtUtc": "2026-06-05T00:00:00+00:00",
      "EffectiveDate": null,
      "EffectiveAge": "5.12:00:00",
      "EffectiveAgeDays": null,
      "Metrics": [
        {
          "Raw": {
            "Path": "$.metrics.cvssMetricV31[0]",
            "Version": "3.1",
            "Type": "Primary",
            "Contributor": "alpha",
            "BaseScore": 9,
            "Severity": "HIGH",
            "Vector": "synthetic"
          },
          "RowId": 10,
          "Reason": null,
          "Mismatch": null
        }
      ],
      "Cvss": {
        "Raw": {
          "Path": "$.metrics.cvssMetricV31[0]",
          "Version": "3.1",
          "Type": "Primary",
          "Contributor": "alpha",
          "BaseScore": 9,
          "Severity": "HIGH",
          "Vector": "synthetic"
        },
        "RowId": 10,
        "Reason": null,
        "Mismatch": null
      },
      "Epss": null,
      "Kev": null,
      "EpssMismatch": null,
      "Snapshot": {
        "RecordId": 1,
        "Id": 12,
        "Modified": "2026-06-05T00:00:00+00:00"
      },
      "State": "Valid",
      "Disposition": "Selected",
      "Reasons": []
    },
    {
      "RecordId": 2,
      "SourceId": 2,
      "Code": "EPSS",
      "ExternalId": "CVE-2021-44228",
      "RetrievedAtUtc": "2026-06-10T12:00:00+00:00",
      "PayloadHash": "4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245",
      "ComputedHash": "4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245",
      "Integrity": "Valid",
      "RetrievalAge": "00:00:00",
      "Extractor": "paired-v1",
      "Parsed": true,
      "TemporalEligible": true,
      "Normalized": true,
      "Published": null,
      "EffectiveAtUtc": null,
      "EffectiveDate": "2026-06-09",
      "EffectiveAge": null,
      "EffectiveAgeDays": 1,
      "Metrics": [],
      "Cvss": null,
      "Epss": {
        "Score": 0.6,
        "Percentile": 0.85,
        "RowId": 22,
        "ScorePath": "$.epss",
        "PercentilePath": "$.percentile",
        "DatePath": "$.date"
      },
      "Kev": null,
      "EpssMismatch": null,
      "Snapshot": null,
      "State": "Valid",
      "Disposition": "Selected",
      "Reasons": []
    }
  ],
  "Limitations": []
}
```

</details>

<details>
<summary>3. EPSS only. Percentile 0.85 remains separate from E = 0.6.</summary>

```json
{
  "Request": {
    "CveId": "CVE-2021-44228",
    "Cutoff": "2026-06-10T12:00:00+00:00",
    "Mode": "Observed"
  },
  "Policy": {
    "EpssDays": 7,
    "NvdReviewDays": 90,
    "KevReviewDays": 90
  },
  "Cvss": null,
  "C": null,
  "Epss": {
    "Score": 0.6,
    "Percentile": 0.85,
    "RowId": 22,
    "ScorePath": "$.epss",
    "PercentilePath": "$.percentile",
    "DatePath": "$.date"
  },
  "ScoreDate": "2026-06-09",
  "E": 0.6,
  "ListedByCutoff": null,
  "ListingDate": null,
  "ContinuousCoverage": 1,
  "Providers": [
    {
      "Code": "NVD",
      "RecordCount": 0,
      "State": "Missing",
      "Eligible": false,
      "RepresentativeId": null,
      "Reasons": [
        "NoLocalEvidence"
      ]
    },
    {
      "Code": "EPSS",
      "RecordCount": 1,
      "State": "Valid",
      "Eligible": true,
      "RepresentativeId": 2,
      "Reasons": []
    },
    {
      "Code": "CISA_KEV",
      "RecordCount": 0,
      "State": "Unknown",
      "Eligible": false,
      "RepresentativeId": null,
      "Reasons": [
        "NoLocalEvidence"
      ]
    }
  ],
  "Candidates": [
    {
      "RecordId": 2,
      "SourceId": 2,
      "Code": "EPSS",
      "ExternalId": "CVE-2021-44228",
      "RetrievedAtUtc": "2026-06-10T12:00:00+00:00",
      "PayloadHash": "4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245",
      "ComputedHash": "4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245",
      "Integrity": "Valid",
      "RetrievalAge": "00:00:00",
      "Extractor": "paired-v1",
      "Parsed": true,
      "TemporalEligible": true,
      "Normalized": true,
      "Published": null,
      "EffectiveAtUtc": null,
      "EffectiveDate": "2026-06-09",
      "EffectiveAge": null,
      "EffectiveAgeDays": 1,
      "Metrics": [],
      "Cvss": null,
      "Epss": {
        "Score": 0.6,
        "Percentile": 0.85,
        "RowId": 22,
        "ScorePath": "$.epss",
        "PercentilePath": "$.percentile",
        "DatePath": "$.date"
      },
      "Kev": null,
      "EpssMismatch": null,
      "Snapshot": null,
      "State": "Valid",
      "Disposition": "Selected",
      "Reasons": []
    }
  ],
  "Limitations": []
}
```

</details>

<details>
<summary>4. KEV only. The positive survives with no continuous features.</summary>

```json
{
  "Request": {
    "CveId": "CVE-2021-44228",
    "Cutoff": "2026-06-10T12:00:00+00:00",
    "Mode": "Observed"
  },
  "Policy": {
    "EpssDays": 7,
    "NvdReviewDays": 90,
    "KevReviewDays": 90
  },
  "Cvss": null,
  "C": null,
  "Epss": null,
  "ScoreDate": null,
  "E": null,
  "ListedByCutoff": true,
  "ListingDate": "2026-01-01",
  "ContinuousCoverage": 0,
  "Providers": [
    {
      "Code": "NVD",
      "RecordCount": 0,
      "State": "Missing",
      "Eligible": false,
      "RepresentativeId": null,
      "Reasons": [
        "NoLocalEvidence"
      ]
    },
    {
      "Code": "EPSS",
      "RecordCount": 0,
      "State": "Missing",
      "Eligible": false,
      "RepresentativeId": null,
      "Reasons": [
        "NoLocalEvidence"
      ]
    },
    {
      "Code": "CISA_KEV",
      "RecordCount": 1,
      "State": "Valid",
      "Eligible": true,
      "RepresentativeId": 3,
      "Reasons": []
    }
  ],
  "Candidates": [
    {
      "RecordId": 3,
      "SourceId": 3,
      "Code": "CISA_KEV",
      "ExternalId": "CVE-2021-44228",
      "RetrievedAtUtc": "2026-06-10T12:00:00+00:00",
      "PayloadHash": "47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D",
      "ComputedHash": "47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D",
      "Integrity": "Valid",
      "RetrievalAge": "00:00:00",
      "Extractor": "raw-v1",
      "Parsed": true,
      "TemporalEligible": true,
      "Normalized": null,
      "Published": null,
      "EffectiveAtUtc": null,
      "EffectiveDate": "2026-01-01",
      "EffectiveAge": null,
      "EffectiveAgeDays": 160,
      "Metrics": [],
      "Cvss": null,
      "Epss": null,
      "Kev": {
        "CveId": "CVE-2021-44228",
        "DateAdded": "2026-01-01",
        "Vendor": "Example",
        "Product": "Widget",
        "Ransomware": "Unknown",
        "DatePath": "$.dateAdded",
        "IdentityPath": "$.cveID",
        "VendorPath": "$.vendorProject",
        "ProductPath": "$.product",
        "RansomwarePath": "$.knownRansomwareCampaignUse"
      },
      "EpssMismatch": null,
      "Snapshot": null,
      "State": "Valid",
      "Disposition": "Selected",
      "Reasons": []
    }
  ],
  "Limitations": []
}
```

</details>

<details>
<summary>5. Conflict. Two equally timed EPSS scores disagree, so E remains null.</summary>

```json
{
  "Request": {
    "CveId": "CVE-2021-44228",
    "Cutoff": "2026-06-10T12:00:00+00:00",
    "Mode": "Observed"
  },
  "Policy": {
    "EpssDays": 7,
    "NvdReviewDays": 90,
    "KevReviewDays": 90
  },
  "Cvss": null,
  "C": null,
  "Epss": {
    "Score": 0.1,
    "Percentile": 0.85,
    "RowId": 24,
    "ScorePath": "$.epss",
    "PercentilePath": "$.percentile",
    "DatePath": "$.date"
  },
  "ScoreDate": "2026-06-09",
  "E": null,
  "ListedByCutoff": null,
  "ListingDate": null,
  "ContinuousCoverage": 0,
  "Providers": [
    {
      "Code": "NVD",
      "RecordCount": 0,
      "State": "Missing",
      "Eligible": false,
      "RepresentativeId": null,
      "Reasons": [
        "NoLocalEvidence"
      ]
    },
    {
      "Code": "EPSS",
      "RecordCount": 2,
      "State": "Conflicting",
      "Eligible": false,
      "RepresentativeId": 4,
      "Reasons": [
        "SimultaneousEpssConflict"
      ]
    },
    {
      "Code": "CISA_KEV",
      "RecordCount": 0,
      "State": "Unknown",
      "Eligible": false,
      "RepresentativeId": null,
      "Reasons": [
        "NoLocalEvidence"
      ]
    }
  ],
  "Candidates": [
    {
      "RecordId": 2,
      "SourceId": 2,
      "Code": "EPSS",
      "ExternalId": "CVE-2021-44228",
      "RetrievedAtUtc": "2026-06-10T12:00:00+00:00",
      "PayloadHash": "4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245",
      "ComputedHash": "4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245",
      "Integrity": "Valid",
      "RetrievalAge": "00:00:00",
      "Extractor": "paired-v1",
      "Parsed": true,
      "TemporalEligible": true,
      "Normalized": true,
      "Published": null,
      "EffectiveAtUtc": null,
      "EffectiveDate": "2026-06-09",
      "EffectiveAge": null,
      "EffectiveAgeDays": 1,
      "Metrics": [],
      "Cvss": null,
      "Epss": {
        "Score": 0.6,
        "Percentile": 0.85,
        "RowId": 22,
        "ScorePath": "$.epss",
        "PercentilePath": "$.percentile",
        "DatePath": "$.date"
      },
      "Kev": null,
      "EpssMismatch": null,
      "Snapshot": null,
      "State": "Conflicting",
      "Disposition": "Disputed",
      "Reasons": [
        "SimultaneousEpssConflict"
      ]
    },
    {
      "RecordId": 4,
      "SourceId": 2,
      "Code": "EPSS",
      "ExternalId": "CVE-2021-44228",
      "RetrievedAtUtc": "2026-06-10T12:00:00+00:00",
      "PayloadHash": "E6225C630EF23BCF61237B49741516A1C9C2DC13C0B1FA623F47EAE1F1127F13",
      "ComputedHash": "E6225C630EF23BCF61237B49741516A1C9C2DC13C0B1FA623F47EAE1F1127F13",
      "Integrity": "Valid",
      "RetrievalAge": "00:00:00",
      "Extractor": "paired-v1",
      "Parsed": true,
      "TemporalEligible": true,
      "Normalized": true,
      "Published": null,
      "EffectiveAtUtc": null,
      "EffectiveDate": "2026-06-09",
      "EffectiveAge": null,
      "EffectiveAgeDays": 1,
      "Metrics": [],
      "Cvss": null,
      "Epss": {
        "Score": 0.1,
        "Percentile": 0.85,
        "RowId": 24,
        "ScorePath": "$.epss",
        "PercentilePath": "$.percentile",
        "DatePath": "$.date"
      },
      "Kev": null,
      "EpssMismatch": null,
      "Snapshot": null,
      "State": "Conflicting",
      "Disposition": "Disputed",
      "Reasons": [
        "SimultaneousEpssConflict"
      ]
    }
  ],
  "Limitations": []
}
```

</details>

<details>
<summary>6. Approximate June 10 reconstruction. A June 11 correction is outside the cutoff and absent from the trace.</summary>

```json
{
  "Request": {
    "CveId": "CVE-2021-44228",
    "Cutoff": "2026-06-10T12:00:00+00:00",
    "Mode": "Reconstruction"
  },
  "Policy": {
    "EpssDays": 7,
    "NvdReviewDays": 90,
    "KevReviewDays": 90
  },
  "Cvss": null,
  "C": null,
  "Epss": {
    "Score": 0.6,
    "Percentile": 0.85,
    "RowId": null,
    "ScorePath": "$.epss",
    "PercentilePath": "$.percentile",
    "DatePath": "$.date"
  },
  "ScoreDate": "2026-06-09",
  "E": 0.6,
  "ListedByCutoff": null,
  "ListingDate": null,
  "ContinuousCoverage": 1,
  "Providers": [
    {
      "Code": "NVD",
      "RecordCount": 0,
      "State": "Missing",
      "Eligible": false,
      "RepresentativeId": null,
      "Reasons": [
        "NoLocalEvidence"
      ]
    },
    {
      "Code": "EPSS",
      "RecordCount": 1,
      "State": "Valid",
      "Eligible": true,
      "RepresentativeId": 2,
      "Reasons": []
    },
    {
      "Code": "CISA_KEV",
      "RecordCount": 0,
      "State": "Unknown",
      "Eligible": false,
      "RepresentativeId": null,
      "Reasons": [
        "NoLocalEvidence"
      ]
    }
  ],
  "Candidates": [
    {
      "RecordId": 2,
      "SourceId": 2,
      "Code": "EPSS",
      "ExternalId": "CVE-2021-44228",
      "RetrievedAtUtc": "2026-06-10T12:00:00+00:00",
      "PayloadHash": "4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245",
      "ComputedHash": "4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245",
      "Integrity": "Valid",
      "RetrievalAge": "00:00:00",
      "Extractor": "raw-v1",
      "Parsed": true,
      "TemporalEligible": true,
      "Normalized": null,
      "Published": null,
      "EffectiveAtUtc": null,
      "EffectiveDate": "2026-06-09",
      "EffectiveAge": null,
      "EffectiveAgeDays": 1,
      "Metrics": [],
      "Cvss": null,
      "Epss": {
        "Score": 0.6,
        "Percentile": 0.85,
        "RowId": null,
        "ScorePath": "$.epss",
        "PercentilePath": "$.percentile",
        "DatePath": "$.date"
      },
      "Kev": null,
      "EpssMismatch": null,
      "Snapshot": null,
      "State": "Valid",
      "Disposition": "Selected",
      "Reasons": []
    }
  ],
  "Limitations": [
    "ApproximateRetrieval",
    "HistoricalVisibilityUnknown",
    "MutableStateIgnored"
  ]
}
```

</details>

## 18. Complete test inventory

The new suite adds 42 cases. Names below refer to the test source files in the workspace, with theory cases counted individually.

| FusionPreparationTests method | Cases | Scope |
|---|---:|---|
| ProviderCombinations | 8 | All presence masks including no evidence |
| IdentityAndVisibilityDependOnMode | 1 | Link contradiction, deletion, reconstruction |
| RejectsWrongProviderAndOwnership | 1 | External, raw, child and provider identity |
| IntegrityFailureStopsUse | 5 | Null, empty, malformed, lowercase, whitespace tamper |
| InvalidPayloads | 6 | JSON, schema, duplicates and chronology |
| CutoffBeforeCountsAndChronology | 1 | Microsecond truncation, cutoff and future times |
| EffectiveOrderThenRetrievalThenId | 1 | Late arrivals, same-day corrections, ties, no fallback |
| TiedConflictsKeepAllCandidates | 1 | NVD, EPSS and KEV disputes |
| SupportedVersionsPreserveProvenance | 4 | Supported CVSS versions and provenance |
| AuthorityPrecedesLexicalOrder | 1 | Version, type and contributor comparisons |
| RawOnlyAndDisagreements | 1 | Raw reconstruction and mismatched typed values |
| ZeroIsEligibleAndOutOfRangeIsBlocked | 1 | Boundaries and explicit zeros |
| FreshnessUsesDifferentClocks | 1 | Seven-day and 90-day boundaries |
| OrderCultureAndRepeatedRuns | 1 | Reversed input, repeated serialization, fa-IR, ordered reasons |
| RequestAndResourceGuards | 1 | CVE and UTC validation, budgets and cancellation |
| EquivalentRepresentationsAndTypedOwnership | 1 | Reordered arrays, equivalent ties, wrong provider and owner |
| DatePrecisionAndPolicyInputs | 1 | Custom threshold, KEV paths, ages, no later leakage |

| FusionEvidenceReaderTests method | Cases | Scope |
|---|---:|---|
| NpgsqlTranslatesBoundedQueries | 2 | Offline ToQueryString for both modes and child projections |
| ReadsDetachedGraphWithoutWrites | 3 | InMemory deletion markers, disabled sources, null links, unrelated and later records, no tracked entries, save guard and empty fusion tables |
| ReaderFailsClosedOnLimitOrCancellation | 1 | InMemory empty set, cancellation and oversized payload |

## 19. Build and regression results

Explicit Release builds of ThreatusionProj.csproj and tests/ThreatusionProj.Tests/ThreatusionProj.Tests.csproj succeeded independently, each with **0 warnings and 0 errors**. Both used --no-restore -p:DebugType=None -p:UseAppHost=false. The full test project ran in Release using --no-build --no-restore against the freshly compiled assembly with THREATFUSION_LOCAL_TEST disabled.

| Total | Passed | Failed | Skipped | New permanent cases |
|---:|---:|---:|---:|---:|
| 207 | 205 | 0 | 2 | 42 |

The initial relational translation check exposed an unsupported immutable-array constant in the EF projection. Moving collection initialization to the detached record resolved it. Both Npgsql translation cases passed in the final suite. Existing Swagger tests verify 28 operations on local test hosts. The existing FusionModelTests comparison found no pending relational differences. No migration or snapshot edits were made.

## 20. Remaining limitations and technical debt

- PostgresNormalizationTests.FailureAfterSaveRollsBackSnapshot and ConcurrentCommitsAndReplay remained skipped. InMemory and generated SQL inspection cannot demonstrate real isolation, retries, query plans, rollback, concurrent imports or append-only enforcement. A future isolated PostgreSQL exercise should cover concurrent updates across the five reads.
- The deployed state is user-supplied. No live database was inspected. Existing indexes may require tuning for the external-ID filter. Quantify performance and memory on representative corpora before changing caps.
- Raw reconstruction is approximate. Deduplication hides repeat sightings. Release archival, access control, catalog completeness and historical visibility remain external requirements. Retain the exact version of EpssObservation with the extractor. Compare NVD v1 against normalization fixtures whenever the provider changes.
- Phase 5C reports eligibility and provisional conflicts. It does not adjudicate every domain contradiction, verify the semantic consistency of a CVSS vector with its score, or infer negative KEV evidence. Unparseable, suppressed or integrity-failed records do not supply trusted provider time. Review their exclusion reasons even when another candidate is usable.
- Digest verification detects byte disagreement with the stored hash. It cannot authenticate the publisher. A future writer must separately validate graph ownership, cross-record references and the persistence contract.

## 21. Readiness for Phase 5D

The detached result is ready for offline scoring development after approval. Use the eligible nullable C and E fields, the separate listing state and provider reasons. Keep the representative raw values for explanation. Final policy versioning, calibration studies, feature-quality summaries and end-to-end operational verification remain future work.

## 22. Scope compliance

Only the read port, scoped reader, immutable contracts, pure preparation, DI registration, tests and report were added or updated. Synthetic fixtures ran locally. No live provider requests, database connections, credentials, migrations, model changes, dependency additions, endpoint changes, ingestion changes, backfill, fusion writes, assessment hashes, risk calculations, priority tiers, final confidence labels or request keys. No app shutdown, Rider edits, commit or push. Phase 5D awaits explicit approval.
