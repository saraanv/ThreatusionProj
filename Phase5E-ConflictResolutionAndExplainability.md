# Phase 5E — Conflict resolution and explainability

## 1. Executive summary

FusionExplanationBuilder.Build consumes the immutable result of Phase 5D. It records the consequences of Phase 5C selection and Phase 5D rules without reselecting, rescoring or changing evidence. Each explanation carries the decision, candidate index, issue reports, feature narratives, decision summaries and separate review suggestions. The most recent Phase 5D correction controls quality. A verified listing with incomplete continuous coverage receives review even when its priority override is disabled.

## 2. Existing implementation analysis

- Application/Fusion/FusionContracts.cs defines FusionRequest, FreshnessPolicy, PreparedFeatures, CandidateDecision, MetricChoice and ProviderFeature. FusionExtractor.cs verifies individual retained records. NvdMetrics.cs assigns per-metric reasons. FusionPreparer.cs records the representative and its alternatives. A representative can be disputed, stale or excluded.
- FusionScoringPolicy.cs defines the catalog and immutable result. ScoringInput.cs already validates eligible references. FusionScoringEngine.cs carries ModelScore ratios, contributions and residuals. EvidenceQualityEvaluator.cs preserves issues even under insufficient quality. OperationalQueue.cs compares exact ratios and breaks ties by ordinal CVE.
- IFusionEvidenceReader and Infrastructure/Repositories/FusionEvidenceReader.cs are upstream. Their detached output constrains what can be claimed about local visibility. Neither is invoked by the builder. FusionAssessment and FusionAssessmentEvidence are future destinations only.
- Phase 5A's final amendment, the Phase 5B.1 contracts and 5B.2 migration review, Phase 5C trace and Phase 5D corrected examples establish the boundaries. Existing FusionPreparationTests builders support pure fixtures. FusionEvidenceReaderTests, FusionScoringTests and FusionModelTests remain unchanged.

## 3. Files created and modified

All five files are new. Existing tracked application and test files are unchanged.

| Path | Purpose |
|---|---|
| Application/Fusion/ExplanationInput.cs | Internal consistency checks |
| Application/Fusion/FusionConflictAnalyzer.cs | Immutable explanation records, taxonomy, references and issue grouping |
| Application/Fusion/FusionExplanationBuilder.cs | Pure builder, trace links, templates and guidance |
| tests/ThreatusionProj.Tests/FusionExplanationTests.cs | Integration-style pure tests and sixteen fixtures |
| Phase5E-ConflictResolutionAndExplainability.md | Design, verification and output archive |

## 4. Component responsibilities

Call `FusionExplanationBuilder.Build(scoringResult, cancellationToken)`. ExplanationInput checks and orders the graph. FusionConflictAnalyzer groups explicitly reported issues. The builder connects those groups to existing observations and rules and renders English text. No dependency injection registration or asynchronous service is required.

## 5. Architecture

```mermaid
flowchart LR
  P[Phase 5C PreparedFeatures] --> S[Phase 5D FusionScoringResult]
  S --> V[ExplanationInput]
  V --> A[FusionConflictAnalyzer]
  V --> B[FusionExplanationBuilder]
  A --> B
  B --> X[Immutable FusionExplanation]
  X --> T[Trace and issues]
  X --> R[Deterministic summaries]
  X --> G[Review suggestions]
```

## 6. Explanation decision flow

```mermaid
flowchart TD
  A[Validate registered policy and references] --> B{Consistent?}
  B -->|No| C[Reject input]
  B -->|Yes| D[Read recorded dispositions and reasons]
  D --> E{Comparable conflict code?}
  E -->|Yes| F[Group flagged participants by comparison key]
  E -->|No| G[Single-record issue or scope limitation]
  F --> H[Link candidate IDs and consequences]
  G --> H
  H --> I[Render recorded scores, priority and quality]
  I --> J[Return explanation and separate suggestions]
```

## 7. Input contract and validation

The catalog must recognize the entire policy. ScoringInput.Validate supplies the ordered candidate and provider copy, retrieval bound, feature and identity checks. ExplanationInput validates references in reasons, quality dimensions, representative evidence, model identities, score availability, contribution paths and row IDs, denominator and numerator reconciliation, display residuals, tier/rule consistency, quality prerequisites and reconstruction limitations. It rejects contradictory inputs with argument exceptions. A legitimate null score passes. Cancellation propagates at entry, candidate and issue boundaries and before return.

The checks compare recorded fields. They never call Score, Prepare, a repository or the quality evaluator's classification method. They cannot authenticate a self-consistent fabricated graph or prove that each upstream computation was correct. The trusted preparation and scoring pipeline remains the boundary.

## 8. Conflict taxonomy

The issue code is the original machine-readable reason. These are the implemented IssueKind mappings.

| Kind | Codes |
|---|---|
| Comparable | EqualAuthorityConflict, RevisionConflict, SimultaneousEpssConflict, ListingDateConflict |
| Representation | MetricMismatch, EpssMismatch, SnapshotMismatch |
| Identity | ExternalIdentityMismatch, RawIdentityMismatch, LinkMismatch, ChildIdentityMismatch, ChildProviderMismatch, ProviderMismatch |
| Integrity | HashMissing, HashMalformed, HashMismatch |
| Validity | InvalidJson, UnsupportedSchema, UnsupportedVersion, InvalidChronology, MissingOrInvalidChronology, InvalidMetricSchema, InvalidMetricType, InvalidBaseScore, InvalidCvss, InvalidProbability |
| Availability | DeletedNvd, MissingNormalization, NoCvss, NoLocalEvidence, NoAdmissibleObservation, UnknownLocalKevStatus |
| Freshness | OldRetrieval, StaleEpss |
| Historical | ApproximateRetrieval, HistoricalVisibilityUnknown, MutableStateIgnored |
| Unknown | Unrecognized codes retain their identifier and available references |

UnknownLocalKevStatus normally appears in Decision.Reasons alongside the provider's NoLocalEvidence or other actual reason. Quality flags such as MaterialIntegrityIssue and MaterialEvidenceConflict are preserved under Decision.Quality.Flags with their source IDs and details. They do not manufacture additional conflict participants.

## 9. Genuine conflicts versus legitimate differences

Only comparable codes identify disputed like-for-like observations. LowerPrecedence and LowerMetricPrecedence remain ordinary trace reasons. Different versions, earlier NVD revisions, EPSS score days, same-day retrieval corrections and equivalent contributors are not automatically disputes. Severity, exploitation probability and historical listing answer different questions. No numerical disagreement threshold is used. Low EPSS can coexist with high CVSS or a verified listing.

## 10. Conflict resolution trace

IDs use category/provider/code/key. Single-record keys use record ID, revision keys use UTC modification ticks, simultaneous EPSS keys use score day and retrieval ticks, and listing disputes use a local listing group. Scope-only IDs use Scope/provider/reason or Scope/history/reason. They are local to one explanation. Only flagged records join a group. Within a single record the flagged metric paths identify alternatives. A revision group records involved revisions and available metrics without claiming all combinations disagree. Exact missing participants remain unknown.

| Resolution | Recorded interpretation |
|---|---|
| Precedence | Issue confined to retained alternatives. Ordinary alternatives already have Alternate disposition and require no conflict. |
| Blocking | Disputed representative blocks continuous use. No replacement value is chosen. |
| PositiveRetained | Disputed listing dates preserve historical positive evidence. |
| Excluded | Affected candidates were excluded. |
| Unknown | No stronger adjudication is established, including scope gaps or warnings on selected evidence. |

FeatureEligible, ScoreAvailable and Quality describe actual outcomes in the presence of the issue. They are not counterfactual causal estimates. Review is issue-level guidance independent of the primary quality label. Original values and times resolve through Participants and Decision.Features.Candidates.

## 11. Provider-specific explanations

- NVD uses the recorded CVSS version, contributor, type, path and base. MetricChoice.Raw includes vector and severity. Candidate metadata gives modification, retrieval, normalized row and integrity. The conversion is base divided by ten. Revision priority is modification, retrieval, then ID. Version preference is 4.0, 3.1, 3.0, 2.0 followed by Primary, Secondary, unspecified and equal contributor authority. A blocked winning revision cannot silently borrow older metrics. Neither cross-version equivalence nor vector consistency is guaranteed.
- EPSS retains probability, percentile, original paths, row ID, date, retrieval and age. The day precedes retrieval and ID. A day is not an exact release instant. Audit values can remain populated when E is absent. Percentile is context only.
- CISA_KEV retains the listing identity, date, vendor, product and ransomware paths. ListingDate can be null with a verified disputed positive. Local silence is unknown. DateAdded cannot establish exploitation onset or current membership.

## 12. Evidence provenance contract

Trace.RecordId indexes exactly one Decision.Features.Candidates record. That immutable record supplies SourceId, Code, ExternalId, PayloadHash, ComputedHash, Integrity, RetrievedAtUtc, effective time or day, ages, Extractor, Parsed, TemporalEligible, Normalized, Disposition, Reasons and extracted values. The trace adds precision, feature key, group IDs and applicable rule or model links. Metric alternatives and typed mismatches remain with their owner. No PayloadJson is included. A zero contribution remains traceable. A provider without evidence has a null representative and an empty participant set under the bounded CVE and cutoff.

## 13. Numerical score explanation

Decision.Operational supplies the exact numerator and denominator and the displayed composite prioritization points. The renderer uses actual registered weights, ToEven and the recorded display residual. Decision.Contributions carries normalized inputs, relative and effective weights, exact term numerators, decimal quotients, displayed terms and evidence references. The 0.9/0.6 pilot yields 55.5 / 0.75 or 74.00. Null reports the missing eligible inputs. Zero reports a calculated result. No partial operational score is inferred.

## 14. Experimental model explanation

The severity and scaled EPSS baselines and active continuous model appear only as carried by the decision. Equal weights appear when equal-v1 was actually selected. ExperimentalKevWeighted carries its own ratio, contributions, provenance and residual. Registered weights are 0.35, 0.40 and 0.25. Both continuous signals are required. A verified positive includes K with denominator 1.00. Unknown listing omits K with denominator 0.75. The comparison does not change operational points, priority, quality or queue order. No empirical superiority is asserted.

## 15. Priority explanation

VerifiedKevPriorityOverride references the representative positive. It assigns urgent without adding operational points. An unscored urgent item retains the same urgent review obligation. StandardQueue is normal review with a continuous score and no urgent assignment. InsufficientContinuousCoverage means no score or active override. KevOverrideDisabled preserves the historical evidence. Ranking remains urgent before standard before insufficient, scored before unscored within urgent, descending exact ratios and canonical CVE ordinal ties. The builder performs no sorting of the operational queue.

## 16. Evidence quality explanation

The renderer follows the recorded Quality.Label. Incomplete coverage without a positive gives insufficient. Incomplete coverage with a positive gives review under either override setting. Complete coverage gives review for material limitations and otherwise supported. Unknown KEV alone does not downgrade support. The disabled KEV-only case has insufficient tier and review quality because queue policy and evidence support are independent.

Quality carries coverage, providers, integrity issues, temporally eligible IDs, freshness flags, conflicts, limitations and reason details. Candidate normalization and lineage remain available. The score denominator describes configured model mass, not a measured global completeness ratio. Global completeness, reliability coefficients and a calibrated confidence percentage are unavailable.

## 17. Historical and temporal limitations

Decision.Features.Request preserves canonical CVE, inclusive cutoff and mode. Observed means local evidence in the captured scope. Reconstruction retains ApproximateRetrieval, HistoricalVisibilityUnknown and MutableStateIgnored. Retrieval is an imperfect knowledge proxy. It cannot prove a record was committed or normalized at cutoff. No historical catalog completeness or historical mutable state is assumed. Future generation time belongs to orchestration.

## 18. Analyst review guidance

The separate Guidance array is deduplicated and ordered by suggestion key. EqualAuthorityConflict maps to Cvss, RevisionConflict to Revision, SimultaneousEpssConflict to Epss, ListingDateConflict to Listing, StaleEpss to Freshness and MissingNormalization to Normalization. Integrity and representation issues have their own suggestions. Other reviewable issues share Review. Urgent unscored cases add Urgent. These ten possible suggestions are bounded and perform no action.

## 19. Immutable explanation contract

The following types are implemented in FusionConflictAnalyzer.cs. Arrays are immutable. The embedded Decision is the authoritative ordered graph rather than a second mutable data store.

```csharp
public enum IssueKind { Comparable, Representation, Identity, Integrity, Validity, Availability, Freshness, Historical, Unknown }
public enum Resolution { Precedence, Blocking, PositiveRetained, Excluded, Unknown }

public sealed record EvidenceReference(long RecordId, string? Path, long? RowId);
public sealed record EvidenceIssue(string Id, IssueKind Category, string Code, string Provider, string Feature,
    ImmutableArray<EvidenceReference> Participants, long? RepresentativeId, Resolution Resolution,
    bool FeatureEligible, bool ScoreAvailable, QualityLabel Quality, bool Review, string Explanation);
public sealed record ReviewSuggestion(string Code, string Suggestion);
public sealed record EvidenceTrace(long RecordId, string Feature, string Precision, Disposition Disposition,
    ImmutableArray<string> IssueIds, ImmutableArray<string> Rules);
public sealed record FeatureExplanation(string Provider, string Feature, long? RepresentativeId,
    Availability State, bool Eligible, ImmutableArray<string> Reasons, string Summary);
public sealed record FusionExplanation(int SchemaVersion, string RendererVersion, FusionScoringResult Decision,
    ImmutableArray<FeatureExplanation> Features, ImmutableArray<EvidenceIssue> Issues,
    ImmutableArray<EvidenceTrace> Trace, ImmutableArray<ReviewSuggestion> Guidance,
    string Numerical, string Comparison, string Priority, string Quality, string Temporal, string Summary);
```

## 20. Deterministic rendering rules

Schema 1 and english-v1 use invariant decimal, day and timestamp formatting. Evidence is ordered by ID, providers and issues ordinally, references by ID and path, scoring reasons by code, ID and detail. The human summary includes the first eight issues and explicitly indicates overflow. Structured issues remain complete. Unrecognized codes have a conservative fallback. Consumers should use codes for logic and escape source-supplied text for their own display context.

## 21. Persistence compatibility

Future work can freeze structured sections and renderer versions in FusionAssessment.Decision with the approved policy in Policy. Split out one FusionAssessmentEvidence.Observation per retained candidate including all metric alternatives, effective precision, status, hash and trace links. Do not create absence rows. Preserve the composite owner key and lowercase persisted enums. Freeze source-derived text and avoid live joins on retrieval. Phase 5F must define canonical bytes, explicit nulls, ordered references, decimal strings, UTC microseconds and day-only representation. Diagnostic JSON below is not a canonical storage encoding. No fingerprint, hash generation, writer or API was added.

## 22. Complete synthetic JSON examples

All examples use synthetic fixtures with CVE-2021-44228 as an illustrative identifier. They are actual outputs from FusionExplanationTests.Fixture using System.Text.Json and camel-case enum names. Whitespace is diagnostic. The embedded scoring result and all explanation sections are included in each block.

<details>
<summary>1. Clean three-provider evidence</summary>

```json
{"SchemaVersion":1,"RendererVersion":"english-v1",
"Decision":{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0.9,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.6,"ListedByCutoff":true,"ListingDate":"2026-01-01","ContinuousCoverage":2,
"Providers":[{"Code":"CISA_KEV","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":3,
"Reasons":[]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,
"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,
"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,
"Metrics":[],"Cvss":null,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":3,"SourceId":3,"Code":"CISA_KEV","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","ComputedHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-01-01","EffectiveAge":null,"EffectiveAgeDays":160,
"Metrics":[],"Cvss":null,"Epss":null,
"Kev":{"CveId":"CVE-2021-44228","DateAdded":"2026-01-01","Vendor":"Example","Product":"Widget","Ransomware":"Unknown","DatePath":"$.dateAdded","IdentityPath":"$.cveID","VendorPath":"$.vendorProject","ProductPath":"$.product","RansomwarePath":"$.knownRansomwareCampaignUse"},"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,
"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1",
"Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":60.0,"Denominator":1,"Score":60.0},
"Weighted":{"Model":"weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Operational":{"Model":"kev-rule-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":80.500,"Denominator":1.00,"Score":80.5},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.35,"Numerator":31.500,"Points":31.5,"DisplayPoints":31.5,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.4,"Numerator":24.000,"Points":24.0,"DisplayPoints":24.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"},
{"Signal":"K","Availability":"valid","Value":1,"Weight":0.25,"EffectiveWeight":0.25,"Numerator":25.00,"Points":25,"DisplayPoints":25,"SourceRecordId":3,"RowId":null,"Path":"$.cveID"}],"RoundingDifference":0.0},"Tier":"urgent",
"Quality":{"Label":"supported","ContinuousCoverage":2,
"PresentProviders":["CISA_KEV","EPSS","NVD"],
"IntegrityIssues":[],
"TemporalEligible":[1,2,3],
"FreshnessFlags":[],
"Conflicts":[],
"Limitations":[],
"Flags":[]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],"RoundingDifference":0.0,
"PriorityRule":{"Code":"VerifiedKevPriorityOverride","SourceRecordId":3,"Detail":null},
"Reasons":[{"Code":"BothContinuousSignalsEligible","SourceRecordId":null,"Detail":null},
{"Code":"VerifiedKevPriorityOverride","SourceRecordId":3,"Detail":null},
{"Code":"WeightedScoreCalculated","SourceRecordId":null,"Detail":null}],"PriorityScore":74.0},
"Features":[{"Provider":"CISA_KEV","Feature":"K","RepresentativeId":3,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"CISA_KEV record 3, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Verified historical listing dated 2026-01-01. Listing does not establish current membership or exploitation onset. Provider state Valid."},
{"Provider":"EPSS","Feature":"E","RepresentativeId":2,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"EPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.6, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.6. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid."},
{"Provider":"NVD","Feature":"C","RepresentativeId":1,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"NVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid."}],
"Issues":[],
"Trace":[{"RecordId":1,"Feature":"C","Precision":"timestamp","Disposition":"selected",
"IssueIds":[],
"Rules":["cvss-v1","experimental-kev-weighted-v1","kev-rule-v1","weighted-v1"]},
{"RecordId":2,"Feature":"E","Precision":"day","Disposition":"selected",
"IssueIds":[],
"Rules":["epss-v1","experimental-kev-weighted-v1","kev-rule-v1","weighted-v1"]},
{"RecordId":3,"Feature":"K","Precision":"day","Disposition":"selected",
"IssueIds":[],
"Rules":["VerifiedKevPriorityOverride","experimental-kev-weighted-v1"]}],
"Guidance":[],"Numerical":"kev-rule-v1 uses relative weights 0.35 for C and 0.40 for E. 55.500/0.75 displayed as 74.00 composite prioritization points. ToEven display residual 0.0.","Comparison":"Severity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline 60.0/1 displayed as 60.00. weighted-v1 55.500/0.75 displayed as 74.00. Experimental experimental-kev-weighted-v1 80.500/1.00 displayed as 80.50. Only the experimental comparison includes a listing term. Comparison points do not determine queue order.","Priority":"Verified historical listing activates the priority override without adding operational points.","Quality":"Both continuous features are eligible without material review flags.","Temporal":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.","Summary":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.\nCISA_KEV record 3, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Verified historical listing dated 2026-01-01. Listing does not establish current membership or exploitation onset. Provider state Valid.\nEPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.6, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.6. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid.\nNVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid.\nApplied threatfusion-pilot-v1 with fusion-1.\nkev-rule-v1 uses relative weights 0.35 for C and 0.40 for E. 55.500/0.75 displayed as 74.00 composite prioritization points. ToEven display residual 0.0.\nSeverity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline 60.0/1 displayed as 60.00. weighted-v1 55.500/0.75 displayed as 74.00. Experimental experimental-kev-weighted-v1 80.500/1.00 displayed as 80.50. Only the experimental comparison includes a listing term. Comparison points do not determine queue order.\nUrgent (VerifiedKevPriorityOverride). Verified historical listing activates the priority override without adding operational points.\nSupported (evidence-coverage-v1). Both continuous features are eligible without material review flags."}
```

</details>

<details>
<summary>2. Continuous evidence with unknown KEV</summary>

```json
{"SchemaVersion":1,"RendererVersion":"english-v1",
"Decision":{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0.9,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.6,"ListedByCutoff":null,"ListingDate":null,"ContinuousCoverage":2,
"Providers":[{"Code":"CISA_KEV","RecordCount":0,"State":"unknown","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,
"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,
"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,
"Metrics":[],"Cvss":null,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,
"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1",
"Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":60.0,"Denominator":1,"Score":60.0},
"Weighted":{"Model":"weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Operational":{"Model":"kev-rule-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],"RoundingDifference":0.0},"Tier":"standard",
"Quality":{"Label":"supported","ContinuousCoverage":2,
"PresentProviders":["EPSS","NVD"],
"IntegrityIssues":[],
"TemporalEligible":[1,2],
"FreshnessFlags":[],
"Conflicts":[],
"Limitations":[],
"Flags":[]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],"RoundingDifference":0.0,
"PriorityRule":{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"BothContinuousSignalsEligible","SourceRecordId":null,"Detail":null},
{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
{"Code":"UnknownLocalKevStatus","SourceRecordId":null,"Detail":null},
{"Code":"WeightedScoreCalculated","SourceRecordId":null,"Detail":null}],"PriorityScore":74.0},
"Features":[{"Provider":"CISA_KEV","Feature":"K","RepresentativeId":null,"State":"unknown","Eligible":false,
"Reasons":["NoLocalEvidence"],"Summary":"CISA_KEV has 0 local records and no representative. Listing status is unknown within this scope. Provider state Unknown."},
{"Provider":"EPSS","Feature":"E","RepresentativeId":2,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"EPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.6, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.6. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid."},
{"Provider":"NVD","Feature":"C","RepresentativeId":1,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"NVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid."}],
"Issues":[{"Id":"Scope/CISA_KEV/NoLocalEvidence","Category":"availability","Code":"NoLocalEvidence","Provider":"CISA_KEV","Feature":"K",
"Participants":[],"RepresentativeId":null,"Resolution":"unknown","FeatureEligible":false,"ScoreAvailable":true,"Quality":"supported","Review":false,"Explanation":"Provider scope only. No additional evidence is inferred."}],
"Trace":[{"RecordId":1,"Feature":"C","Precision":"timestamp","Disposition":"selected",
"IssueIds":[],
"Rules":["cvss-v1","experimental-kev-weighted-v1","kev-rule-v1","weighted-v1"]},
{"RecordId":2,"Feature":"E","Precision":"day","Disposition":"selected",
"IssueIds":[],
"Rules":["epss-v1","experimental-kev-weighted-v1","kev-rule-v1","weighted-v1"]}],
"Guidance":[],"Numerical":"kev-rule-v1 uses relative weights 0.35 for C and 0.40 for E. 55.500/0.75 displayed as 74.00 composite prioritization points. ToEven display residual 0.0.","Comparison":"Severity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline 60.0/1 displayed as 60.00. weighted-v1 55.500/0.75 displayed as 74.00. Experimental experimental-kev-weighted-v1 55.500/0.75 displayed as 74.00. Unknown listing status is omitted from the experimental denominator. Comparison points do not determine queue order.","Priority":"The eligible continuous score enters the normal review queue without an urgent assignment.","Quality":"Both continuous features are eligible without material review flags.","Temporal":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.","Summary":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.\nCISA_KEV has 0 local records and no representative. Listing status is unknown within this scope. Provider state Unknown.\nEPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.6, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.6. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid.\nNVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid.\nApplied threatfusion-pilot-v1 with fusion-1.\nkev-rule-v1 uses relative weights 0.35 for C and 0.40 for E. 55.500/0.75 displayed as 74.00 composite prioritization points. ToEven display residual 0.0.\nSeverity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline 60.0/1 displayed as 60.00. weighted-v1 55.500/0.75 displayed as 74.00. Experimental experimental-kev-weighted-v1 55.500/0.75 displayed as 74.00. Unknown listing status is omitted from the experimental denominator. Comparison points do not determine queue order.\nStandard (StandardQueue). The eligible continuous score enters the normal review queue without an urgent assignment.\nSupported (evidence-coverage-v1). Both continuous features are eligible without material review flags.\nScope/CISA_KEV/NoLocalEvidence \u2014 Provider scope only. No additional evidence is inferred."}
```

</details>

<details>
<summary>3. CVSS only</summary>

```json
{"SchemaVersion":1,"RendererVersion":"english-v1",
"Decision":{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0.9,"Epss":null,"ScoreDate":null,"E":null,"ListedByCutoff":null,"ListingDate":null,"ContinuousCoverage":1,
"Providers":[{"Code":"CISA_KEV","RecordCount":0,"State":"unknown","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"EPSS","RecordCount":0,"State":"missing","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,
"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,
"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,
"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1",
"Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":null,"Denominator":1,"Score":null},
"Weighted":{"Model":"weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Operational":{"Model":"kev-rule-v1","Numerator":null,"Denominator":0.75,"Score":null},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"missing","Value":null,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null}],"RoundingDifference":null},"Tier":"insufficient",
"Quality":{"Label":"insufficient","ContinuousCoverage":1,
"PresentProviders":["NVD"],
"IntegrityIssues":[],
"TemporalEligible":[1],
"FreshnessFlags":[],
"Conflicts":[],
"Limitations":[],
"Flags":[]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"missing","Value":null,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null}],"RoundingDifference":null,
"PriorityRule":{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
{"Code":"MissingEligibleEpss","SourceRecordId":null,"Detail":null},
{"Code":"UnknownLocalKevStatus","SourceRecordId":null,"Detail":null}],"PriorityScore":null},
"Features":[{"Provider":"CISA_KEV","Feature":"K","RepresentativeId":null,"State":"unknown","Eligible":false,
"Reasons":["NoLocalEvidence"],"Summary":"CISA_KEV has 0 local records and no representative. Listing status is unknown within this scope. Provider state Unknown."},
{"Provider":"EPSS","Feature":"E","RepresentativeId":null,"State":"missing","Eligible":false,
"Reasons":["NoLocalEvidence"],"Summary":"EPSS has 0 local records and no representative. E unavailable. Score day precedes retrieval and ID. Percentile is separate context. Provider state Missing."},
{"Provider":"NVD","Feature":"C","RepresentativeId":1,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"NVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid."}],
"Issues":[{"Id":"Scope/CISA_KEV/NoLocalEvidence","Category":"availability","Code":"NoLocalEvidence","Provider":"CISA_KEV","Feature":"K",
"Participants":[],"RepresentativeId":null,"Resolution":"unknown","FeatureEligible":false,"ScoreAvailable":false,"Quality":"insufficient","Review":false,"Explanation":"Provider scope only. No additional evidence is inferred."},
{"Id":"Scope/EPSS/NoLocalEvidence","Category":"availability","Code":"NoLocalEvidence","Provider":"EPSS","Feature":"E",
"Participants":[],"RepresentativeId":null,"Resolution":"unknown","FeatureEligible":false,"ScoreAvailable":false,"Quality":"insufficient","Review":false,"Explanation":"Provider scope only. No additional evidence is inferred."}],
"Trace":[{"RecordId":1,"Feature":"C","Precision":"timestamp","Disposition":"selected",
"IssueIds":[],
"Rules":["cvss-v1"]}],
"Guidance":[],"Numerical":"Both eligible continuous signals are required. No composite points are available. Missing E.","Comparison":"Severity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline unavailable. weighted-v1 unavailable. Experimental experimental-kev-weighted-v1 unavailable. Unknown listing status is omitted from the experimental denominator. Comparison points do not determine queue order.","Priority":"No continuous score or active urgent rule is available. This does not establish absence of exploitation.","Quality":"Continuous coverage is incomplete and no verified listing is available.","Temporal":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.","Summary":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.\nCISA_KEV has 0 local records and no representative. Listing status is unknown within this scope. Provider state Unknown.\nEPSS has 0 local records and no representative. E unavailable. Score day precedes retrieval and ID. Percentile is separate context. Provider state Missing.\nNVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid.\nApplied threatfusion-pilot-v1 with fusion-1.\nBoth eligible continuous signals are required. No composite points are available. Missing E.\nSeverity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline unavailable. weighted-v1 unavailable. Experimental experimental-kev-weighted-v1 unavailable. Unknown listing status is omitted from the experimental denominator. Comparison points do not determine queue order.\nInsufficient (InsufficientContinuousCoverage). No continuous score or active urgent rule is available. This does not establish absence of exploitation.\nInsufficient (evidence-coverage-v1). Continuous coverage is incomplete and no verified listing is available.\nScope/CISA_KEV/NoLocalEvidence \u2014 Provider scope only. No additional evidence is inferred.\nScope/EPSS/NoLocalEvidence \u2014 Provider scope only. No additional evidence is inferred."}
```

</details>

<details>
<summary>4. EPSS only</summary>

```json
{"SchemaVersion":1,"RendererVersion":"english-v1",
"Decision":{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"Cvss":null,"C":null,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.6,"ListedByCutoff":null,"ListingDate":null,"ContinuousCoverage":1,
"Providers":[{"Code":"CISA_KEV","RecordCount":0,"State":"unknown","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":0,"State":"missing","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]}],
"Candidates":[{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,
"Metrics":[],"Cvss":null,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,
"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1",
"Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":null,"Denominator":1,"Score":null},
"EpssBaseline":{"Model":"epss-v1","Numerator":60.0,"Denominator":1,"Score":60.0},
"Weighted":{"Model":"weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Operational":{"Model":"kev-rule-v1","Numerator":null,"Denominator":0.75,"Score":null},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Contributions":[{"Signal":"C","Availability":"missing","Value":null,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],"RoundingDifference":null},"Tier":"insufficient",
"Quality":{"Label":"insufficient","ContinuousCoverage":1,
"PresentProviders":["EPSS"],
"IntegrityIssues":[],
"TemporalEligible":[2],
"FreshnessFlags":[],
"Conflicts":[],
"Limitations":[],
"Flags":[]},
"Contributions":[{"Signal":"C","Availability":"missing","Value":null,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],"RoundingDifference":null,
"PriorityRule":{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
{"Code":"MissingEligibleCvss","SourceRecordId":null,"Detail":null},
{"Code":"UnknownLocalKevStatus","SourceRecordId":null,"Detail":null}],"PriorityScore":null},
"Features":[{"Provider":"CISA_KEV","Feature":"K","RepresentativeId":null,"State":"unknown","Eligible":false,
"Reasons":["NoLocalEvidence"],"Summary":"CISA_KEV has 0 local records and no representative. Listing status is unknown within this scope. Provider state Unknown."},
{"Provider":"EPSS","Feature":"E","RepresentativeId":2,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"EPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.6, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.6. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid."},
{"Provider":"NVD","Feature":"C","RepresentativeId":null,"State":"missing","Eligible":false,
"Reasons":["NoLocalEvidence"],"Summary":"NVD has 0 local records and no representative. C unavailable. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Missing."}],
"Issues":[{"Id":"Scope/CISA_KEV/NoLocalEvidence","Category":"availability","Code":"NoLocalEvidence","Provider":"CISA_KEV","Feature":"K",
"Participants":[],"RepresentativeId":null,"Resolution":"unknown","FeatureEligible":false,"ScoreAvailable":false,"Quality":"insufficient","Review":false,"Explanation":"Provider scope only. No additional evidence is inferred."},
{"Id":"Scope/NVD/NoLocalEvidence","Category":"availability","Code":"NoLocalEvidence","Provider":"NVD","Feature":"C",
"Participants":[],"RepresentativeId":null,"Resolution":"unknown","FeatureEligible":false,"ScoreAvailable":false,"Quality":"insufficient","Review":false,"Explanation":"Provider scope only. No additional evidence is inferred."}],
"Trace":[{"RecordId":2,"Feature":"E","Precision":"day","Disposition":"selected",
"IssueIds":[],
"Rules":["epss-v1"]}],
"Guidance":[],"Numerical":"Both eligible continuous signals are required. No composite points are available. Missing C.","Comparison":"Severity baseline unavailable. Scaled EPSS baseline 60.0/1 displayed as 60.00. weighted-v1 unavailable. Experimental experimental-kev-weighted-v1 unavailable. Unknown listing status is omitted from the experimental denominator. Comparison points do not determine queue order.","Priority":"No continuous score or active urgent rule is available. This does not establish absence of exploitation.","Quality":"Continuous coverage is incomplete and no verified listing is available.","Temporal":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.","Summary":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.\nCISA_KEV has 0 local records and no representative. Listing status is unknown within this scope. Provider state Unknown.\nEPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.6, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.6. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid.\nNVD has 0 local records and no representative. C unavailable. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Missing.\nApplied threatfusion-pilot-v1 with fusion-1.\nBoth eligible continuous signals are required. No composite points are available. Missing C.\nSeverity baseline unavailable. Scaled EPSS baseline 60.0/1 displayed as 60.00. weighted-v1 unavailable. Experimental experimental-kev-weighted-v1 unavailable. Unknown listing status is omitted from the experimental denominator. Comparison points do not determine queue order.\nInsufficient (InsufficientContinuousCoverage). No continuous score or active urgent rule is available. This does not establish absence of exploitation.\nInsufficient (evidence-coverage-v1). Continuous coverage is incomplete and no verified listing is available.\nScope/CISA_KEV/NoLocalEvidence \u2014 Provider scope only. No additional evidence is inferred.\nScope/NVD/NoLocalEvidence \u2014 Provider scope only. No additional evidence is inferred."}
```

</details>

<details>
<summary>5. KEV only with enabled override</summary>

```json
{"SchemaVersion":1,"RendererVersion":"english-v1",
"Decision":{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"Cvss":null,"C":null,"Epss":null,"ScoreDate":null,"E":null,"ListedByCutoff":true,"ListingDate":"2026-01-01","ContinuousCoverage":0,
"Providers":[{"Code":"CISA_KEV","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":3,
"Reasons":[]},
{"Code":"EPSS","RecordCount":0,"State":"missing","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"NVD","RecordCount":0,"State":"missing","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]}],
"Candidates":[{"RecordId":3,"SourceId":3,"Code":"CISA_KEV","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","ComputedHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-01-01","EffectiveAge":null,"EffectiveAgeDays":160,
"Metrics":[],"Cvss":null,"Epss":null,
"Kev":{"CveId":"CVE-2021-44228","DateAdded":"2026-01-01","Vendor":"Example","Product":"Widget","Ransomware":"Unknown","DatePath":"$.dateAdded","IdentityPath":"$.cveID","VendorPath":"$.vendorProject","ProductPath":"$.product","RansomwarePath":"$.knownRansomwareCampaignUse"},"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,
"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1",
"Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":null,"Denominator":1,"Score":null},
"EpssBaseline":{"Model":"epss-v1","Numerator":null,"Denominator":1,"Score":null},
"Weighted":{"Model":"weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Operational":{"Model":"kev-rule-v1","Numerator":null,"Denominator":0.75,"Score":null},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":null,"Denominator":1.00,"Score":null},
"Contributions":[{"Signal":"C","Availability":"missing","Value":null,"Weight":0.35,"EffectiveWeight":0.35,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null},
{"Signal":"E","Availability":"missing","Value":null,"Weight":0.40,"EffectiveWeight":0.4,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null},
{"Signal":"K","Availability":"valid","Value":1,"Weight":0.25,"EffectiveWeight":0.25,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":3,"RowId":null,"Path":"$.cveID"}],"RoundingDifference":null},"Tier":"urgent",
"Quality":{"Label":"review","ContinuousCoverage":0,
"PresentProviders":["CISA_KEV"],
"IntegrityIssues":[],
"TemporalEligible":[3],
"FreshnessFlags":[],
"Conflicts":[],
"Limitations":[],
"Flags":[{"Code":"IncompleteCoverageWithVerifiedKev","SourceRecordId":null,"Detail":null}]},
"Contributions":[{"Signal":"C","Availability":"missing","Value":null,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null},
{"Signal":"E","Availability":"missing","Value":null,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null}],"RoundingDifference":null,
"PriorityRule":{"Code":"VerifiedKevPriorityOverride","SourceRecordId":3,"Detail":null},
"Reasons":[{"Code":"EvidenceReviewRequired","SourceRecordId":null,"Detail":null},
{"Code":"IncompleteCoverageWithVerifiedKev","SourceRecordId":null,"Detail":null},
{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
{"Code":"MissingEligibleCvss","SourceRecordId":null,"Detail":null},
{"Code":"MissingEligibleEpss","SourceRecordId":null,"Detail":null},
{"Code":"VerifiedKevPriorityOverride","SourceRecordId":3,"Detail":null}],"PriorityScore":null},
"Features":[{"Provider":"CISA_KEV","Feature":"K","RepresentativeId":3,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"CISA_KEV record 3, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Verified historical listing dated 2026-01-01. Listing does not establish current membership or exploitation onset. Provider state Valid."},
{"Provider":"EPSS","Feature":"E","RepresentativeId":null,"State":"missing","Eligible":false,
"Reasons":["NoLocalEvidence"],"Summary":"EPSS has 0 local records and no representative. E unavailable. Score day precedes retrieval and ID. Percentile is separate context. Provider state Missing."},
{"Provider":"NVD","Feature":"C","RepresentativeId":null,"State":"missing","Eligible":false,
"Reasons":["NoLocalEvidence"],"Summary":"NVD has 0 local records and no representative. C unavailable. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Missing."}],
"Issues":[{"Id":"Scope/EPSS/NoLocalEvidence","Category":"availability","Code":"NoLocalEvidence","Provider":"EPSS","Feature":"E",
"Participants":[],"RepresentativeId":null,"Resolution":"unknown","FeatureEligible":false,"ScoreAvailable":false,"Quality":"review","Review":false,"Explanation":"Provider scope only. No additional evidence is inferred."},
{"Id":"Scope/NVD/NoLocalEvidence","Category":"availability","Code":"NoLocalEvidence","Provider":"NVD","Feature":"C",
"Participants":[],"RepresentativeId":null,"Resolution":"unknown","FeatureEligible":false,"ScoreAvailable":false,"Quality":"review","Review":false,"Explanation":"Provider scope only. No additional evidence is inferred."}],
"Trace":[{"RecordId":3,"Feature":"K","Precision":"day","Disposition":"selected",
"IssueIds":[],
"Rules":["VerifiedKevPriorityOverride"]}],
"Guidance":[{"Code":"Urgent","Suggestion":"Maintain urgent review despite incomplete continuous coverage."}],"Numerical":"Both eligible continuous signals are required. No composite points are available. Missing C and E.","Comparison":"Severity baseline unavailable. Scaled EPSS baseline unavailable. weighted-v1 unavailable. Experimental experimental-kev-weighted-v1 unavailable. Only the experimental comparison includes a listing term. Comparison points do not determine queue order.","Priority":"Verified historical listing activates the priority override without adding operational points. Unscored urgent cases retain the same urgent review obligation.","Quality":"Verified listing with incomplete continuous coverage requires review independently of the override.","Temporal":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.","Summary":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.\nCISA_KEV record 3, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Verified historical listing dated 2026-01-01. Listing does not establish current membership or exploitation onset. Provider state Valid.\nEPSS has 0 local records and no representative. E unavailable. Score day precedes retrieval and ID. Percentile is separate context. Provider state Missing.\nNVD has 0 local records and no representative. C unavailable. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Missing.\nApplied threatfusion-pilot-v1 with fusion-1.\nBoth eligible continuous signals are required. No composite points are available. Missing C and E.\nSeverity baseline unavailable. Scaled EPSS baseline unavailable. weighted-v1 unavailable. Experimental experimental-kev-weighted-v1 unavailable. Only the experimental comparison includes a listing term. Comparison points do not determine queue order.\nUrgent (VerifiedKevPriorityOverride). Verified historical listing activates the priority override without adding operational points. Unscored urgent cases retain the same urgent review obligation.\nReview (evidence-coverage-v1). Verified listing with incomplete continuous coverage requires review independently of the override.\nScope/EPSS/NoLocalEvidence \u2014 Provider scope only. No additional evidence is inferred.\nScope/NVD/NoLocalEvidence \u2014 Provider scope only. No additional evidence is inferred."}
```

</details>

<details>
<summary>6. KEV only with disabled override</summary>

```json
{"SchemaVersion":1,"RendererVersion":"english-v1",
"Decision":{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"Cvss":null,"C":null,"Epss":null,"ScoreDate":null,"E":null,"ListedByCutoff":true,"ListingDate":"2026-01-01","ContinuousCoverage":0,
"Providers":[{"Code":"CISA_KEV","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":3,
"Reasons":[]},
{"Code":"EPSS","RecordCount":0,"State":"missing","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"NVD","RecordCount":0,"State":"missing","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]}],
"Candidates":[{"RecordId":3,"SourceId":3,"Code":"CISA_KEV","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","ComputedHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-01-01","EffectiveAge":null,"EffectiveAgeDays":160,
"Metrics":[],"Cvss":null,"Epss":null,
"Kev":{"CveId":"CVE-2021-44228","DateAdded":"2026-01-01","Vendor":"Example","Product":"Widget","Ransomware":"Unknown","DatePath":"$.dateAdded","IdentityPath":"$.cveID","VendorPath":"$.vendorProject","ProductPath":"$.product","RansomwarePath":"$.knownRansomwareCampaignUse"},"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"continuous-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":false,
"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1",
"Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":null,"Denominator":1,"Score":null},
"EpssBaseline":{"Model":"epss-v1","Numerator":null,"Denominator":1,"Score":null},
"Weighted":{"Model":"weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Operational":{"Model":"kev-rule-v1","Numerator":null,"Denominator":0.75,"Score":null},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":null,"Denominator":1.00,"Score":null},
"Contributions":[{"Signal":"C","Availability":"missing","Value":null,"Weight":0.35,"EffectiveWeight":0.35,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null},
{"Signal":"E","Availability":"missing","Value":null,"Weight":0.40,"EffectiveWeight":0.4,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null},
{"Signal":"K","Availability":"valid","Value":1,"Weight":0.25,"EffectiveWeight":0.25,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":3,"RowId":null,"Path":"$.cveID"}],"RoundingDifference":null},"Tier":"insufficient",
"Quality":{"Label":"review","ContinuousCoverage":0,
"PresentProviders":["CISA_KEV"],
"IntegrityIssues":[],
"TemporalEligible":[3],
"FreshnessFlags":[],
"Conflicts":[],
"Limitations":[],
"Flags":[{"Code":"IncompleteCoverageWithVerifiedKev","SourceRecordId":null,"Detail":null}]},
"Contributions":[{"Signal":"C","Availability":"missing","Value":null,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null},
{"Signal":"E","Availability":"missing","Value":null,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null}],"RoundingDifference":null,
"PriorityRule":{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"EvidenceReviewRequired","SourceRecordId":null,"Detail":null},
{"Code":"IncompleteCoverageWithVerifiedKev","SourceRecordId":null,"Detail":null},
{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
{"Code":"KevOverrideDisabled","SourceRecordId":3,"Detail":null},
{"Code":"MissingEligibleCvss","SourceRecordId":null,"Detail":null},
{"Code":"MissingEligibleEpss","SourceRecordId":null,"Detail":null}],"PriorityScore":null},
"Features":[{"Provider":"CISA_KEV","Feature":"K","RepresentativeId":3,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"CISA_KEV record 3, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Verified historical listing dated 2026-01-01. Listing does not establish current membership or exploitation onset. Provider state Valid."},
{"Provider":"EPSS","Feature":"E","RepresentativeId":null,"State":"missing","Eligible":false,
"Reasons":["NoLocalEvidence"],"Summary":"EPSS has 0 local records and no representative. E unavailable. Score day precedes retrieval and ID. Percentile is separate context. Provider state Missing."},
{"Provider":"NVD","Feature":"C","RepresentativeId":null,"State":"missing","Eligible":false,
"Reasons":["NoLocalEvidence"],"Summary":"NVD has 0 local records and no representative. C unavailable. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Missing."}],
"Issues":[{"Id":"Scope/EPSS/NoLocalEvidence","Category":"availability","Code":"NoLocalEvidence","Provider":"EPSS","Feature":"E",
"Participants":[],"RepresentativeId":null,"Resolution":"unknown","FeatureEligible":false,"ScoreAvailable":false,"Quality":"review","Review":false,"Explanation":"Provider scope only. No additional evidence is inferred."},
{"Id":"Scope/NVD/NoLocalEvidence","Category":"availability","Code":"NoLocalEvidence","Provider":"NVD","Feature":"C",
"Participants":[],"RepresentativeId":null,"Resolution":"unknown","FeatureEligible":false,"ScoreAvailable":false,"Quality":"review","Review":false,"Explanation":"Provider scope only. No additional evidence is inferred."}],
"Trace":[{"RecordId":3,"Feature":"K","Precision":"day","Disposition":"selected",
"IssueIds":[],
"Rules":[]}],
"Guidance":[],"Numerical":"Both eligible continuous signals are required. No composite points are available. Missing C and E.","Comparison":"Severity baseline unavailable. Scaled EPSS baseline unavailable. weighted-v1 unavailable. Experimental experimental-kev-weighted-v1 unavailable. Only the experimental comparison includes a listing term. Comparison points do not determine queue order.","Priority":"No continuous score or active urgent rule is available. This does not establish absence of exploitation. The override is disabled. The verified positive remains evidence.","Quality":"Verified listing with incomplete continuous coverage requires review independently of the override.","Temporal":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.","Summary":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.\nCISA_KEV record 3, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Verified historical listing dated 2026-01-01. Listing does not establish current membership or exploitation onset. Provider state Valid.\nEPSS has 0 local records and no representative. E unavailable. Score day precedes retrieval and ID. Percentile is separate context. Provider state Missing.\nNVD has 0 local records and no representative. C unavailable. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Missing.\nApplied continuous-v1 with fusion-1.\nBoth eligible continuous signals are required. No composite points are available. Missing C and E.\nSeverity baseline unavailable. Scaled EPSS baseline unavailable. weighted-v1 unavailable. Experimental experimental-kev-weighted-v1 unavailable. Only the experimental comparison includes a listing term. Comparison points do not determine queue order.\nInsufficient (InsufficientContinuousCoverage). No continuous score or active urgent rule is available. This does not establish absence of exploitation. The override is disabled. The verified positive remains evidence.\nReview (evidence-coverage-v1). Verified listing with incomplete continuous coverage requires review independently of the override.\nScope/EPSS/NoLocalEvidence \u2014 Provider scope only. No additional evidence is inferred.\nScope/NVD/NoLocalEvidence \u2014 Provider scope only. No additional evidence is inferred."}
```

</details>

<details>
<summary>7. Eligible zeros</summary>

```json
{"SchemaVersion":1,"RendererVersion":"english-v1",
"Decision":{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":0,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0,
"Epss":{"Score":0,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0,"ListedByCutoff":null,"ListingDate":null,"ContinuousCoverage":2,
"Providers":[{"Code":"CISA_KEV","RecordCount":0,"State":"unknown","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"10C3F36D4B32E1945A50F920329DE1F99D48AF5BEBBF86673BC8B5FA57D4873D","ComputedHash":"10C3F36D4B32E1945A50F920329DE1F99D48AF5BEBBF86673BC8B5FA57D4873D","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,
"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":0,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":0,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,
"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"83647C6EB32D506F39AF7C229E7D825F94C99D7BBB345151F6A416FFE089B095","ComputedHash":"83647C6EB32D506F39AF7C229E7D825F94C99D7BBB345151F6A416FFE089B095","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,
"Metrics":[],"Cvss":null,
"Epss":{"Score":0,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,
"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1",
"Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":0,"Denominator":1,"Score":0},
"EpssBaseline":{"Model":"epss-v1","Numerator":0,"Denominator":1,"Score":0},
"Weighted":{"Model":"weighted-v1","Numerator":0.00,"Denominator":0.75,"Score":0},
"Operational":{"Model":"kev-rule-v1","Numerator":0.00,"Denominator":0.75,"Score":0},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":0.00,"Denominator":0.75,"Score":0},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":0.00,"Points":0,"DisplayPoints":0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":0.00,"Points":0,"DisplayPoints":0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],"RoundingDifference":0},"Tier":"standard",
"Quality":{"Label":"supported","ContinuousCoverage":2,
"PresentProviders":["EPSS","NVD"],
"IntegrityIssues":[],
"TemporalEligible":[1,2],
"FreshnessFlags":[],
"Conflicts":[],
"Limitations":[],
"Flags":[]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":0.00,"Points":0,"DisplayPoints":0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":0.00,"Points":0,"DisplayPoints":0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],"RoundingDifference":0,
"PriorityRule":{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"BothContinuousSignalsEligible","SourceRecordId":null,"Detail":null},
{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
{"Code":"UnknownLocalKevStatus","SourceRecordId":null,"Detail":null},
{"Code":"WeightedScoreCalculated","SourceRecordId":null,"Detail":null}],"PriorityScore":0},
"Features":[{"Provider":"CISA_KEV","Feature":"K","RepresentativeId":null,"State":"unknown","Eligible":false,
"Reasons":["NoLocalEvidence"],"Summary":"CISA_KEV has 0 local records and no representative. Listing status is unknown within this scope. Provider state Unknown."},
{"Provider":"EPSS","Feature":"E","RepresentativeId":2,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"EPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid."},
{"Provider":"NVD","Feature":"C","RepresentativeId":1,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"NVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 0 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid."}],
"Issues":[{"Id":"Scope/CISA_KEV/NoLocalEvidence","Category":"availability","Code":"NoLocalEvidence","Provider":"CISA_KEV","Feature":"K",
"Participants":[],"RepresentativeId":null,"Resolution":"unknown","FeatureEligible":false,"ScoreAvailable":true,"Quality":"supported","Review":false,"Explanation":"Provider scope only. No additional evidence is inferred."}],
"Trace":[{"RecordId":1,"Feature":"C","Precision":"timestamp","Disposition":"selected",
"IssueIds":[],
"Rules":["cvss-v1","experimental-kev-weighted-v1","kev-rule-v1","weighted-v1"]},
{"RecordId":2,"Feature":"E","Precision":"day","Disposition":"selected",
"IssueIds":[],
"Rules":["epss-v1","experimental-kev-weighted-v1","kev-rule-v1","weighted-v1"]}],
"Guidance":[],"Numerical":"kev-rule-v1 uses relative weights 0.35 for C and 0.40 for E. 0.00/0.75 displayed as 0.00 composite prioritization points. ToEven display residual 0. Zero is a calculated result.","Comparison":"Severity baseline 0/1 displayed as 0.00. Scaled EPSS baseline 0/1 displayed as 0.00. weighted-v1 0.00/0.75 displayed as 0.00. Experimental experimental-kev-weighted-v1 0.00/0.75 displayed as 0.00. Unknown listing status is omitted from the experimental denominator. Comparison points do not determine queue order.","Priority":"The eligible continuous score enters the normal review queue without an urgent assignment.","Quality":"Both continuous features are eligible without material review flags.","Temporal":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.","Summary":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.\nCISA_KEV has 0 local records and no representative. Listing status is unknown within this scope. Provider state Unknown.\nEPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid.\nNVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 0 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid.\nApplied threatfusion-pilot-v1 with fusion-1.\nkev-rule-v1 uses relative weights 0.35 for C and 0.40 for E. 0.00/0.75 displayed as 0.00 composite prioritization points. ToEven display residual 0. Zero is a calculated result.\nSeverity baseline 0/1 displayed as 0.00. Scaled EPSS baseline 0/1 displayed as 0.00. weighted-v1 0.00/0.75 displayed as 0.00. Experimental experimental-kev-weighted-v1 0.00/0.75 displayed as 0.00. Unknown listing status is omitted from the experimental denominator. Comparison points do not determine queue order.\nStandard (StandardQueue). The eligible continuous score enters the normal review queue without an urgent assignment.\nSupported (evidence-coverage-v1). Both continuous features are eligible without material review flags.\nScope/CISA_KEV/NoLocalEvidence \u2014 Provider scope only. No additional evidence is inferred."}
```

</details>

<details>
<summary>8. Simultaneous EPSS disagreement</summary>

```json
{"SchemaVersion":1,"RendererVersion":"english-v1",
"Decision":{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0.9,
"Epss":{"Score":0.3,"Percentile":0.85,"RowId":24,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":null,"ListedByCutoff":null,"ListingDate":null,"ContinuousCoverage":1,
"Providers":[{"Code":"CISA_KEV","RecordCount":0,"State":"unknown","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"EPSS","RecordCount":2,"State":"conflicting","Eligible":false,"RepresentativeId":4,
"Reasons":["SimultaneousEpssConflict"]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,
"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,
"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,
"Metrics":[],"Cvss":null,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"conflicting","Disposition":"disputed",
"Reasons":["SimultaneousEpssConflict"]},
{"RecordId":4,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"F3EBA2A0DD421DF98DF6D2042A808982042E2754206015EF79EA59F99D5D2E62","ComputedHash":"F3EBA2A0DD421DF98DF6D2042A808982042E2754206015EF79EA59F99D5D2E62","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,
"Metrics":[],"Cvss":null,
"Epss":{"Score":0.3,"Percentile":0.85,"RowId":24,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"conflicting","Disposition":"disputed",
"Reasons":["SimultaneousEpssConflict"]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,
"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1",
"Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":null,"Denominator":1,"Score":null},
"Weighted":{"Model":"weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Operational":{"Model":"kev-rule-v1","Numerator":null,"Denominator":0.75,"Score":null},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"conflicting","Value":null,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":4,"RowId":24,"Path":"$.epss"}],"RoundingDifference":null},"Tier":"insufficient",
"Quality":{"Label":"insufficient","ContinuousCoverage":1,
"PresentProviders":["EPSS","NVD"],
"IntegrityIssues":[],
"TemporalEligible":[1,2,4],
"FreshnessFlags":[],
"Conflicts":[2,4],
"Limitations":[],
"Flags":[{"Code":"MaterialEvidenceConflict","SourceRecordId":2,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":2,"Detail":"SimultaneousEpssConflict"},
{"Code":"MaterialEvidenceConflict","SourceRecordId":4,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":4,"Detail":"SimultaneousEpssConflict"}]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"conflicting","Value":null,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":4,"RowId":24,"Path":"$.epss"}],"RoundingDifference":null,
"PriorityRule":{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":2,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":2,"Detail":"SimultaneousEpssConflict"},
{"Code":"MaterialEvidenceConflict","SourceRecordId":4,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":4,"Detail":"SimultaneousEpssConflict"},
{"Code":"MissingEligibleEpss","SourceRecordId":null,"Detail":null},
{"Code":"UnknownLocalKevStatus","SourceRecordId":null,"Detail":null}],"PriorityScore":null},
"Features":[{"Provider":"CISA_KEV","Feature":"K","RepresentativeId":null,"State":"unknown","Eligible":false,
"Reasons":["NoLocalEvidence"],"Summary":"CISA_KEV has 0 local records and no representative. Listing status is unknown within this scope. Provider state Unknown."},
{"Provider":"EPSS","Feature":"E","RepresentativeId":4,"State":"conflicting","Eligible":false,
"Reasons":["SimultaneousEpssConflict"],"Summary":"EPSS record 4, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Disputed. Audit probability 0.3, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. E unavailable. Score day precedes retrieval and ID. Percentile is separate context. Provider state Conflicting."},
{"Provider":"NVD","Feature":"C","RepresentativeId":1,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"NVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid."}],
"Issues":[{"Id":"Comparable/EPSS/SimultaneousEpssConflict/20260609-639166896000000000","Category":"comparable","Code":"SimultaneousEpssConflict","Provider":"EPSS","Feature":"E",
"Participants":[{"RecordId":2,"Path":"$.epss","RowId":22},
{"RecordId":4,"Path":"$.epss","RowId":24}],"RepresentativeId":4,"Resolution":"blocking","FeatureEligible":false,"ScoreAvailable":false,"Quality":"insufficient","Review":true,"Explanation":"EPSS values differ at equal score day and retrieval time."},
{"Id":"Scope/CISA_KEV/NoLocalEvidence","Category":"availability","Code":"NoLocalEvidence","Provider":"CISA_KEV","Feature":"K",
"Participants":[],"RepresentativeId":null,"Resolution":"unknown","FeatureEligible":false,"ScoreAvailable":false,"Quality":"insufficient","Review":false,"Explanation":"Provider scope only. No additional evidence is inferred."}],
"Trace":[{"RecordId":1,"Feature":"C","Precision":"timestamp","Disposition":"selected",
"IssueIds":[],
"Rules":["cvss-v1"]},
{"RecordId":2,"Feature":"E","Precision":"day","Disposition":"disputed",
"IssueIds":["Comparable/EPSS/SimultaneousEpssConflict/20260609-639166896000000000"],
"Rules":["evidence-coverage-v1"]},
{"RecordId":4,"Feature":"E","Precision":"day","Disposition":"disputed",
"IssueIds":["Comparable/EPSS/SimultaneousEpssConflict/20260609-639166896000000000"],
"Rules":["evidence-coverage-v1"]}],
"Guidance":[{"Code":"Epss","Suggestion":"Investigate simultaneous EPSS observations."}],"Numerical":"Both eligible continuous signals are required. No composite points are available. Missing E.","Comparison":"Severity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline unavailable. weighted-v1 unavailable. Experimental experimental-kev-weighted-v1 unavailable. Unknown listing status is omitted from the experimental denominator. Comparison points do not determine queue order.","Priority":"No continuous score or active urgent rule is available. This does not establish absence of exploitation.","Quality":"Continuous coverage is incomplete and no verified listing is available.","Temporal":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.","Summary":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.\nCISA_KEV has 0 local records and no representative. Listing status is unknown within this scope. Provider state Unknown.\nEPSS record 4, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Disputed. Audit probability 0.3, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. E unavailable. Score day precedes retrieval and ID. Percentile is separate context. Provider state Conflicting.\nNVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid.\nApplied threatfusion-pilot-v1 with fusion-1.\nBoth eligible continuous signals are required. No composite points are available. Missing E.\nSeverity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline unavailable. weighted-v1 unavailable. Experimental experimental-kev-weighted-v1 unavailable. Unknown listing status is omitted from the experimental denominator. Comparison points do not determine queue order.\nInsufficient (InsufficientContinuousCoverage). No continuous score or active urgent rule is available. This does not establish absence of exploitation.\nInsufficient (evidence-coverage-v1). Continuous coverage is incomplete and no verified listing is available.\nComparable/EPSS/SimultaneousEpssConflict/20260609-639166896000000000 \u2014 EPSS values differ at equal score day and retrieval time.\nScope/CISA_KEV/NoLocalEvidence \u2014 Provider scope only. No additional evidence is inferred."}
```

</details>

<details>
<summary>9. Equal-authority CVSS disagreement</summary>

```json
{"SchemaVersion":1,"RendererVersion":"english-v1",
"Decision":{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"Cvss":null,"C":null,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.6,"ListedByCutoff":null,"ListingDate":null,"ContinuousCoverage":1,
"Providers":[{"Code":"CISA_KEV","RecordCount":0,"State":"unknown","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":1,"State":"conflicting","Eligible":false,"RepresentativeId":1,
"Reasons":["EqualAuthorityConflict"]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"2CFC791CFC5A9325781754DA836AA0F2CC867DBB5AD4CE563731EF5CCB6C2D7F","ComputedHash":"2CFC791CFC5A9325781754DA836AA0F2CC867DBB5AD4CE563731EF5CCB6C2D7F","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,
"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":"EqualAuthorityConflict","Mismatch":null},
{"Raw":{"Path":"$.metrics.cvssMetricV31[1]","Version":"3.1","Type":"Primary","Contributor":"beta","BaseScore":5,"Severity":"HIGH","Vector":"synthetic"},"RowId":11,"Reason":"EqualAuthorityConflict","Mismatch":null}],"Cvss":null,"Epss":null,"Kev":null,"EpssMismatch":null,
"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"conflicting","Disposition":"disputed",
"Reasons":["EqualAuthorityConflict"]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,
"Metrics":[],"Cvss":null,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,
"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1",
"Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":null,"Denominator":1,"Score":null},
"EpssBaseline":{"Model":"epss-v1","Numerator":60.0,"Denominator":1,"Score":60.0},
"Weighted":{"Model":"weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Operational":{"Model":"kev-rule-v1","Numerator":null,"Denominator":0.75,"Score":null},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Contributions":[{"Signal":"C","Availability":"conflicting","Value":null,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":1,"RowId":null,"Path":null},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],"RoundingDifference":null},"Tier":"insufficient",
"Quality":{"Label":"insufficient","ContinuousCoverage":1,
"PresentProviders":["EPSS","NVD"],
"IntegrityIssues":[],
"TemporalEligible":[1,2],
"FreshnessFlags":[],
"Conflicts":[1],
"Limitations":[],
"Flags":[{"Code":"MaterialEvidenceConflict","SourceRecordId":1,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":1,"Detail":"EqualAuthorityConflict"}]},
"Contributions":[{"Signal":"C","Availability":"conflicting","Value":null,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":1,"RowId":null,"Path":null},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],"RoundingDifference":null,
"PriorityRule":{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":1,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":1,"Detail":"EqualAuthorityConflict"},
{"Code":"MissingEligibleCvss","SourceRecordId":null,"Detail":null},
{"Code":"UnknownLocalKevStatus","SourceRecordId":null,"Detail":null}],"PriorityScore":null},
"Features":[{"Provider":"CISA_KEV","Feature":"K","RepresentativeId":null,"State":"unknown","Eligible":false,
"Reasons":["NoLocalEvidence"],"Summary":"CISA_KEV has 0 local records and no representative. Listing status is unknown within this scope. Provider state Unknown."},
{"Provider":"EPSS","Feature":"E","RepresentativeId":2,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"EPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.6, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.6. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid."},
{"Provider":"NVD","Feature":"C","RepresentativeId":1,"State":"conflicting","Eligible":false,
"Reasons":["EqualAuthorityConflict"],"Summary":"NVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Disputed. C unavailable. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Conflicting."}],
"Issues":[{"Id":"Comparable/NVD/EqualAuthorityConflict/1","Category":"comparable","Code":"EqualAuthorityConflict","Provider":"NVD","Feature":"C",
"Participants":[{"RecordId":1,"Path":"$.metrics.cvssMetricV31[0]","RowId":10},
{"RecordId":1,"Path":"$.metrics.cvssMetricV31[1]","RowId":11}],"RepresentativeId":1,"Resolution":"blocking","FeatureEligible":false,"ScoreAvailable":false,"Quality":"insufficient","Review":true,"Explanation":"Equal-authority metrics disagree. Lexical order cannot settle the score."},
{"Id":"Scope/CISA_KEV/NoLocalEvidence","Category":"availability","Code":"NoLocalEvidence","Provider":"CISA_KEV","Feature":"K",
"Participants":[],"RepresentativeId":null,"Resolution":"unknown","FeatureEligible":false,"ScoreAvailable":false,"Quality":"insufficient","Review":false,"Explanation":"Provider scope only. No additional evidence is inferred."}],
"Trace":[{"RecordId":1,"Feature":"C","Precision":"timestamp","Disposition":"disputed",
"IssueIds":["Comparable/NVD/EqualAuthorityConflict/1"],
"Rules":["evidence-coverage-v1"]},
{"RecordId":2,"Feature":"E","Precision":"day","Disposition":"selected",
"IssueIds":[],
"Rules":["epss-v1"]}],
"Guidance":[{"Code":"Cvss","Suggestion":"Inspect the equal-authority metric alternatives."}],"Numerical":"Both eligible continuous signals are required. No composite points are available. Missing C.","Comparison":"Severity baseline unavailable. Scaled EPSS baseline 60.0/1 displayed as 60.00. weighted-v1 unavailable. Experimental experimental-kev-weighted-v1 unavailable. Unknown listing status is omitted from the experimental denominator. Comparison points do not determine queue order.","Priority":"No continuous score or active urgent rule is available. This does not establish absence of exploitation.","Quality":"Continuous coverage is incomplete and no verified listing is available.","Temporal":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.","Summary":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.\nCISA_KEV has 0 local records and no representative. Listing status is unknown within this scope. Provider state Unknown.\nEPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.6, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.6. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid.\nNVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Disputed. C unavailable. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Conflicting.\nApplied threatfusion-pilot-v1 with fusion-1.\nBoth eligible continuous signals are required. No composite points are available. Missing C.\nSeverity baseline unavailable. Scaled EPSS baseline 60.0/1 displayed as 60.00. weighted-v1 unavailable. Experimental experimental-kev-weighted-v1 unavailable. Unknown listing status is omitted from the experimental denominator. Comparison points do not determine queue order.\nInsufficient (InsufficientContinuousCoverage). No continuous score or active urgent rule is available. This does not establish absence of exploitation.\nInsufficient (evidence-coverage-v1). Continuous coverage is incomplete and no verified listing is available.\nComparable/NVD/EqualAuthorityConflict/1 \u2014 Equal-authority metrics disagree. Lexical order cannot settle the score.\nScope/CISA_KEV/NoLocalEvidence \u2014 Provider scope only. No additional evidence is inferred."}
```

</details>

<details>
<summary>10. Disputed listing date</summary>

```json
{"SchemaVersion":1,"RendererVersion":"english-v1",
"Decision":{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0.9,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.6,"ListedByCutoff":true,"ListingDate":null,"ContinuousCoverage":2,
"Providers":[{"Code":"CISA_KEV","RecordCount":2,"State":"conflicting","Eligible":true,"RepresentativeId":4,
"Reasons":["ListingDateConflict"]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,
"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,
"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,
"Metrics":[],"Cvss":null,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":3,"SourceId":3,"Code":"CISA_KEV","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","ComputedHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-01-01","EffectiveAge":null,"EffectiveAgeDays":160,
"Metrics":[],"Cvss":null,"Epss":null,
"Kev":{"CveId":"CVE-2021-44228","DateAdded":"2026-01-01","Vendor":"Example","Product":"Widget","Ransomware":"Unknown","DatePath":"$.dateAdded","IdentityPath":"$.cveID","VendorPath":"$.vendorProject","ProductPath":"$.product","RansomwarePath":"$.knownRansomwareCampaignUse"},"EpssMismatch":null,"Snapshot":null,"State":"conflicting","Disposition":"disputed",
"Reasons":["ListingDateConflict"]},
{"RecordId":4,"SourceId":3,"Code":"CISA_KEV","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"0B5577C86ADEC9A516FDCC13D3A43C0CF36D2E70C223F1196DCA7593203FE245","ComputedHash":"0B5577C86ADEC9A516FDCC13D3A43C0CF36D2E70C223F1196DCA7593203FE245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-02-01","EffectiveAge":null,"EffectiveAgeDays":129,
"Metrics":[],"Cvss":null,"Epss":null,
"Kev":{"CveId":"CVE-2021-44228","DateAdded":"2026-02-01","Vendor":"Example","Product":"Widget","Ransomware":"Unknown","DatePath":"$.dateAdded","IdentityPath":"$.cveID","VendorPath":"$.vendorProject","ProductPath":"$.product","RansomwarePath":"$.knownRansomwareCampaignUse"},"EpssMismatch":null,"Snapshot":null,"State":"conflicting","Disposition":"disputed",
"Reasons":["ListingDateConflict"]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,
"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1",
"Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":60.0,"Denominator":1,"Score":60.0},
"Weighted":{"Model":"weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Operational":{"Model":"kev-rule-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":80.500,"Denominator":1.00,"Score":80.5},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.35,"Numerator":31.500,"Points":31.5,"DisplayPoints":31.5,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.4,"Numerator":24.000,"Points":24.0,"DisplayPoints":24.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"},
{"Signal":"K","Availability":"conflicting","Value":1,"Weight":0.25,"EffectiveWeight":0.25,"Numerator":25.00,"Points":25,"DisplayPoints":25,"SourceRecordId":4,"RowId":null,"Path":"$.cveID"}],"RoundingDifference":0.0},"Tier":"urgent",
"Quality":{"Label":"review","ContinuousCoverage":2,
"PresentProviders":["CISA_KEV","EPSS","NVD"],
"IntegrityIssues":[],
"TemporalEligible":[1,2,3,4],
"FreshnessFlags":[],
"Conflicts":[3,4],
"Limitations":[],
"Flags":[{"Code":"MaterialEvidenceConflict","SourceRecordId":3,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":3,"Detail":"ListingDateConflict"},
{"Code":"MaterialEvidenceConflict","SourceRecordId":4,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":4,"Detail":"ListingDateConflict"}]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],"RoundingDifference":0.0,
"PriorityRule":{"Code":"VerifiedKevPriorityOverride","SourceRecordId":4,"Detail":null},
"Reasons":[{"Code":"BothContinuousSignalsEligible","SourceRecordId":null,"Detail":null},
{"Code":"EvidenceReviewRequired","SourceRecordId":null,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":3,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":3,"Detail":"ListingDateConflict"},
{"Code":"MaterialEvidenceConflict","SourceRecordId":4,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":4,"Detail":"ListingDateConflict"},
{"Code":"VerifiedKevPriorityOverride","SourceRecordId":4,"Detail":null},
{"Code":"WeightedScoreCalculated","SourceRecordId":null,"Detail":null}],"PriorityScore":74.0},
"Features":[{"Provider":"CISA_KEV","Feature":"K","RepresentativeId":4,"State":"conflicting","Eligible":true,
"Reasons":["ListingDateConflict"],"Summary":"CISA_KEV record 4, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Disputed. Historical listing verified with disputed date. Listing does not establish current membership or exploitation onset. Provider state Conflicting."},
{"Provider":"EPSS","Feature":"E","RepresentativeId":2,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"EPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.6, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.6. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid."},
{"Provider":"NVD","Feature":"C","RepresentativeId":1,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"NVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid."}],
"Issues":[{"Id":"Comparable/CISA_KEV/ListingDateConflict/listing","Category":"comparable","Code":"ListingDateConflict","Provider":"CISA_KEV","Feature":"K",
"Participants":[{"RecordId":3,"Path":"$.dateAdded","RowId":null},
{"RecordId":4,"Path":"$.dateAdded","RowId":null}],"RepresentativeId":4,"Resolution":"positiveRetained","FeatureEligible":true,"ScoreAvailable":true,"Quality":"review","Review":true,"Explanation":"The listing dates disagree. The historical positive remains usable."}],
"Trace":[{"RecordId":1,"Feature":"C","Precision":"timestamp","Disposition":"selected",
"IssueIds":[],
"Rules":["cvss-v1","experimental-kev-weighted-v1","kev-rule-v1","weighted-v1"]},
{"RecordId":2,"Feature":"E","Precision":"day","Disposition":"selected",
"IssueIds":[],
"Rules":["epss-v1","experimental-kev-weighted-v1","kev-rule-v1","weighted-v1"]},
{"RecordId":3,"Feature":"K","Precision":"day","Disposition":"disputed",
"IssueIds":["Comparable/CISA_KEV/ListingDateConflict/listing"],
"Rules":["evidence-coverage-v1"]},
{"RecordId":4,"Feature":"K","Precision":"day","Disposition":"disputed",
"IssueIds":["Comparable/CISA_KEV/ListingDateConflict/listing"],
"Rules":["VerifiedKevPriorityOverride","evidence-coverage-v1","experimental-kev-weighted-v1"]}],
"Guidance":[{"Code":"Listing","Suggestion":"Verify the disputed listing dates."}],"Numerical":"kev-rule-v1 uses relative weights 0.35 for C and 0.40 for E. 55.500/0.75 displayed as 74.00 composite prioritization points. ToEven display residual 0.0.","Comparison":"Severity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline 60.0/1 displayed as 60.00. weighted-v1 55.500/0.75 displayed as 74.00. Experimental experimental-kev-weighted-v1 80.500/1.00 displayed as 80.50. Only the experimental comparison includes a listing term. Comparison points do not determine queue order.","Priority":"Verified historical listing activates the priority override without adding operational points.","Quality":"Continuous coverage is complete but material evidence limitations require review.","Temporal":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.","Summary":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.\nCISA_KEV record 4, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Disputed. Historical listing verified with disputed date. Listing does not establish current membership or exploitation onset. Provider state Conflicting.\nEPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.6, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.6. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid.\nNVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid.\nApplied threatfusion-pilot-v1 with fusion-1.\nkev-rule-v1 uses relative weights 0.35 for C and 0.40 for E. 55.500/0.75 displayed as 74.00 composite prioritization points. ToEven display residual 0.0.\nSeverity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline 60.0/1 displayed as 60.00. weighted-v1 55.500/0.75 displayed as 74.00. Experimental experimental-kev-weighted-v1 80.500/1.00 displayed as 80.50. Only the experimental comparison includes a listing term. Comparison points do not determine queue order.\nUrgent (VerifiedKevPriorityOverride). Verified historical listing activates the priority override without adding operational points.\nReview (evidence-coverage-v1). Continuous coverage is complete but material evidence limitations require review.\nComparable/CISA_KEV/ListingDateConflict/listing \u2014 The listing dates disagree. The historical positive remains usable."}
```

</details>

<details>
<summary>11. Failed digest check</summary>

```json
{"SchemaVersion":1,"RendererVersion":"english-v1",
"Decision":{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0.9,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.6,"ListedByCutoff":null,"ListingDate":null,"ContinuousCoverage":2,
"Providers":[{"Code":"CISA_KEV","RecordCount":1,"State":"invalid","Eligible":false,"RepresentativeId":null,
"Reasons":["NoAdmissibleObservation"]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,
"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,
"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,
"Metrics":[],"Cvss":null,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":3,"SourceId":3,"Code":"CISA_KEV","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","ComputedHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","Integrity":"mismatch","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":false,"TemporalEligible":false,"Normalized":null,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":null,"EffectiveAge":null,"EffectiveAgeDays":null,
"Metrics":[],"Cvss":null,"Epss":null,"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"invalid","Disposition":"excluded",
"Reasons":["HashMismatch"]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,
"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1",
"Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":60.0,"Denominator":1,"Score":60.0},
"Weighted":{"Model":"weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Operational":{"Model":"kev-rule-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],"RoundingDifference":0.0},"Tier":"standard",
"Quality":{"Label":"review","ContinuousCoverage":2,
"PresentProviders":["CISA_KEV","EPSS","NVD"],
"IntegrityIssues":[3],
"TemporalEligible":[1,2],
"FreshnessFlags":[],
"Conflicts":[],
"Limitations":[],
"Flags":[{"Code":"InvalidEvidence","SourceRecordId":3,"Detail":null},
{"Code":"MaterialIntegrityIssue","SourceRecordId":3,"Detail":null},
{"Code":"MaterialIntegrityIssue","SourceRecordId":3,"Detail":"HashMismatch"},
{"Code":"UnavailableEvidence","SourceRecordId":null,"Detail":"NoAdmissibleObservation"}]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],"RoundingDifference":0.0,
"PriorityRule":{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"BothContinuousSignalsEligible","SourceRecordId":null,"Detail":null},
{"Code":"EvidenceReviewRequired","SourceRecordId":null,"Detail":null},
{"Code":"InvalidEvidence","SourceRecordId":3,"Detail":null},
{"Code":"MaterialIntegrityIssue","SourceRecordId":3,"Detail":null},
{"Code":"MaterialIntegrityIssue","SourceRecordId":3,"Detail":"HashMismatch"},
{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
{"Code":"UnavailableEvidence","SourceRecordId":null,"Detail":"NoAdmissibleObservation"},
{"Code":"UnknownLocalKevStatus","SourceRecordId":null,"Detail":null},
{"Code":"WeightedScoreCalculated","SourceRecordId":null,"Detail":null}],"PriorityScore":74.0},
"Features":[{"Provider":"CISA_KEV","Feature":"K","RepresentativeId":null,"State":"invalid","Eligible":false,
"Reasons":["NoAdmissibleObservation"],"Summary":"CISA_KEV has 1 local records and no representative. Listing status is unknown within this scope. Provider state Invalid."},
{"Provider":"EPSS","Feature":"E","RepresentativeId":2,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"EPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.6, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.6. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid."},
{"Provider":"NVD","Feature":"C","RepresentativeId":1,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"NVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid."}],
"Issues":[{"Id":"Integrity/CISA_KEV/HashMismatch/3","Category":"integrity","Code":"HashMismatch","Provider":"CISA_KEV","Feature":"K",
"Participants":[{"RecordId":3,"Path":null,"RowId":null}],"RepresentativeId":null,"Resolution":"excluded","FeatureEligible":false,"ScoreAvailable":true,"Quality":"review","Review":true,"Explanation":"Payload integrity could not be verified."},
{"Id":"Scope/CISA_KEV/NoAdmissibleObservation","Category":"availability","Code":"NoAdmissibleObservation","Provider":"CISA_KEV","Feature":"K",
"Participants":[],"RepresentativeId":null,"Resolution":"unknown","FeatureEligible":false,"ScoreAvailable":true,"Quality":"review","Review":true,"Explanation":"Provider scope only. No additional evidence is inferred."}],
"Trace":[{"RecordId":1,"Feature":"C","Precision":"timestamp","Disposition":"selected",
"IssueIds":[],
"Rules":["cvss-v1","experimental-kev-weighted-v1","kev-rule-v1","weighted-v1"]},
{"RecordId":2,"Feature":"E","Precision":"day","Disposition":"selected",
"IssueIds":[],
"Rules":["epss-v1","experimental-kev-weighted-v1","kev-rule-v1","weighted-v1"]},
{"RecordId":3,"Feature":"K","Precision":"unknown","Disposition":"excluded",
"IssueIds":["Integrity/CISA_KEV/HashMismatch/3"],
"Rules":["evidence-coverage-v1"]}],
"Guidance":[{"Code":"Integrity","Suggestion":"Inspect failed integrity checks."},
{"Code":"Review","Suggestion":"Inspect the referenced issue and its recorded limitations."}],"Numerical":"kev-rule-v1 uses relative weights 0.35 for C and 0.40 for E. 55.500/0.75 displayed as 74.00 composite prioritization points. ToEven display residual 0.0.","Comparison":"Severity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline 60.0/1 displayed as 60.00. weighted-v1 55.500/0.75 displayed as 74.00. Experimental experimental-kev-weighted-v1 55.500/0.75 displayed as 74.00. Unknown listing status is omitted from the experimental denominator. Comparison points do not determine queue order.","Priority":"The eligible continuous score enters the normal review queue without an urgent assignment.","Quality":"Continuous coverage is complete but material evidence limitations require review.","Temporal":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.","Summary":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.\nCISA_KEV has 1 local records and no representative. Listing status is unknown within this scope. Provider state Invalid.\nEPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.6, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.6. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid.\nNVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid.\nApplied threatfusion-pilot-v1 with fusion-1.\nkev-rule-v1 uses relative weights 0.35 for C and 0.40 for E. 55.500/0.75 displayed as 74.00 composite prioritization points. ToEven display residual 0.0.\nSeverity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline 60.0/1 displayed as 60.00. weighted-v1 55.500/0.75 displayed as 74.00. Experimental experimental-kev-weighted-v1 55.500/0.75 displayed as 74.00. Unknown listing status is omitted from the experimental denominator. Comparison points do not determine queue order.\nStandard (StandardQueue). The eligible continuous score enters the normal review queue without an urgent assignment.\nReview (evidence-coverage-v1). Continuous coverage is complete but material evidence limitations require review.\nIntegrity/CISA_KEV/HashMismatch/3 \u2014 Payload integrity could not be verified.\nScope/CISA_KEV/NoAdmissibleObservation \u2014 Provider scope only. No additional evidence is inferred."}
```

</details>

<details>
<summary>12. Stale EPSS</summary>

```json
{"SchemaVersion":1,"RendererVersion":"english-v1",
"Decision":{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0.9,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-02","E":null,"ListedByCutoff":null,"ListingDate":null,"ContinuousCoverage":1,
"Providers":[{"Code":"CISA_KEV","RecordCount":0,"State":"unknown","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"EPSS","RecordCount":1,"State":"stale","Eligible":false,"RepresentativeId":2,
"Reasons":["StaleEpss"]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,
"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,
"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"1D5A2C27DA1A8741A3386BF29D67119DE459BF5CAF7A4C25F6F1655D8936B89E","ComputedHash":"1D5A2C27DA1A8741A3386BF29D67119DE459BF5CAF7A4C25F6F1655D8936B89E","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-02","EffectiveAge":null,"EffectiveAgeDays":8,
"Metrics":[],"Cvss":null,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"stale","Disposition":"excluded",
"Reasons":["StaleEpss"]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,
"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1",
"Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":null,"Denominator":1,"Score":null},
"Weighted":{"Model":"weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Operational":{"Model":"kev-rule-v1","Numerator":null,"Denominator":0.75,"Score":null},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"stale","Value":null,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],"RoundingDifference":null},"Tier":"insufficient",
"Quality":{"Label":"insufficient","ContinuousCoverage":1,
"PresentProviders":["EPSS","NVD"],
"IntegrityIssues":[],
"TemporalEligible":[1,2],
"FreshnessFlags":[2],
"Conflicts":[],
"Limitations":[],
"Flags":[{"Code":"StaleEvidence","SourceRecordId":2,"Detail":"StaleEpss"}]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"stale","Value":null,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],"RoundingDifference":null,
"PriorityRule":{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
{"Code":"MissingEligibleEpss","SourceRecordId":null,"Detail":null},
{"Code":"StaleEvidence","SourceRecordId":2,"Detail":"StaleEpss"},
{"Code":"UnknownLocalKevStatus","SourceRecordId":null,"Detail":null}],"PriorityScore":null},
"Features":[{"Provider":"CISA_KEV","Feature":"K","RepresentativeId":null,"State":"unknown","Eligible":false,
"Reasons":["NoLocalEvidence"],"Summary":"CISA_KEV has 0 local records and no representative. Listing status is unknown within this scope. Provider state Unknown."},
{"Provider":"EPSS","Feature":"E","RepresentativeId":2,"State":"stale","Eligible":false,
"Reasons":["StaleEpss"],"Summary":"EPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Excluded. Audit probability 0.6, percentile 0.85, score day 2026-06-02, age 8 days, limit 7. E unavailable. Score day precedes retrieval and ID. Percentile is separate context. Provider state Stale."},
{"Provider":"NVD","Feature":"C","RepresentativeId":1,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"NVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid."}],
"Issues":[{"Id":"Freshness/EPSS/StaleEpss/2","Category":"freshness","Code":"StaleEpss","Provider":"EPSS","Feature":"E",
"Participants":[{"RecordId":2,"Path":"$.epss","RowId":22}],"RepresentativeId":2,"Resolution":"excluded","FeatureEligible":false,"ScoreAvailable":false,"Quality":"insufficient","Review":true,"Explanation":"The observation exceeds the policy age limit."},
{"Id":"Scope/CISA_KEV/NoLocalEvidence","Category":"availability","Code":"NoLocalEvidence","Provider":"CISA_KEV","Feature":"K",
"Participants":[],"RepresentativeId":null,"Resolution":"unknown","FeatureEligible":false,"ScoreAvailable":false,"Quality":"insufficient","Review":false,"Explanation":"Provider scope only. No additional evidence is inferred."}],
"Trace":[{"RecordId":1,"Feature":"C","Precision":"timestamp","Disposition":"selected",
"IssueIds":[],
"Rules":["cvss-v1"]},
{"RecordId":2,"Feature":"E","Precision":"day","Disposition":"excluded",
"IssueIds":["Freshness/EPSS/StaleEpss/2"],
"Rules":["evidence-coverage-v1"]}],
"Guidance":[{"Code":"Freshness","Suggestion":"Consider obtaining a newer EPSS observation."}],"Numerical":"Both eligible continuous signals are required. No composite points are available. Missing E.","Comparison":"Severity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline unavailable. weighted-v1 unavailable. Experimental experimental-kev-weighted-v1 unavailable. Unknown listing status is omitted from the experimental denominator. Comparison points do not determine queue order.","Priority":"No continuous score or active urgent rule is available. This does not establish absence of exploitation.","Quality":"Continuous coverage is incomplete and no verified listing is available.","Temporal":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.","Summary":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.\nCISA_KEV has 0 local records and no representative. Listing status is unknown within this scope. Provider state Unknown.\nEPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Excluded. Audit probability 0.6, percentile 0.85, score day 2026-06-02, age 8 days, limit 7. E unavailable. Score day precedes retrieval and ID. Percentile is separate context. Provider state Stale.\nNVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid.\nApplied threatfusion-pilot-v1 with fusion-1.\nBoth eligible continuous signals are required. No composite points are available. Missing E.\nSeverity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline unavailable. weighted-v1 unavailable. Experimental experimental-kev-weighted-v1 unavailable. Unknown listing status is omitted from the experimental denominator. Comparison points do not determine queue order.\nInsufficient (InsufficientContinuousCoverage). No continuous score or active urgent rule is available. This does not establish absence of exploitation.\nInsufficient (evidence-coverage-v1). Continuous coverage is incomplete and no verified listing is available.\nFreshness/EPSS/StaleEpss/2 \u2014 The observation exceeds the policy age limit.\nScope/CISA_KEV/NoLocalEvidence \u2014 Provider scope only. No additional evidence is inferred."}
```

</details>

<details>
<summary>13. High severity and low EPSS with historical listing</summary>

```json
{"SchemaVersion":1,"RendererVersion":"english-v1",
"Decision":{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":10,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":1,
"Epss":{"Score":0.001,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.001,"ListedByCutoff":true,"ListingDate":"2026-01-01","ContinuousCoverage":2,
"Providers":[{"Code":"CISA_KEV","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":3,
"Reasons":[]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4FAEC5EE4E7BB1AEEE9EFEE7380B75FD39ACAB67FCC6625145FAA0AFCF803CFC","ComputedHash":"4FAEC5EE4E7BB1AEEE9EFEE7380B75FD39ACAB67FCC6625145FAA0AFCF803CFC","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,
"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":10,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":10,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,
"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"1BF406DF4A0317929EC365E597A1D1BBDEEA4673BE250BD983A7D983AD972F96","ComputedHash":"1BF406DF4A0317929EC365E597A1D1BBDEEA4673BE250BD983A7D983AD972F96","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,
"Metrics":[],"Cvss":null,
"Epss":{"Score":0.001,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":3,"SourceId":3,"Code":"CISA_KEV","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","ComputedHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-01-01","EffectiveAge":null,"EffectiveAgeDays":160,
"Metrics":[],"Cvss":null,"Epss":null,
"Kev":{"CveId":"CVE-2021-44228","DateAdded":"2026-01-01","Vendor":"Example","Product":"Widget","Ransomware":"Unknown","DatePath":"$.dateAdded","IdentityPath":"$.cveID","VendorPath":"$.vendorProject","ProductPath":"$.product","RansomwarePath":"$.knownRansomwareCampaignUse"},"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,
"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1",
"Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":100,"Denominator":1,"Score":100},
"EpssBaseline":{"Model":"epss-v1","Numerator":0.100,"Denominator":1,"Score":0.10},
"Weighted":{"Model":"weighted-v1","Numerator":35.04000,"Denominator":0.75,"Score":46.72},
"Operational":{"Model":"kev-rule-v1","Numerator":35.04000,"Denominator":0.75,"Score":46.72},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":60.04000,"Denominator":1.00,"Score":60.04},
"Contributions":[{"Signal":"C","Availability":"valid","Value":1,"Weight":0.35,"EffectiveWeight":0.35,"Numerator":35.00,"Points":35,"DisplayPoints":35,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.001,"Weight":0.40,"EffectiveWeight":0.4,"Numerator":0.04000,"Points":0.040,"DisplayPoints":0.04,"SourceRecordId":2,"RowId":22,"Path":"$.epss"},
{"Signal":"K","Availability":"valid","Value":1,"Weight":0.25,"EffectiveWeight":0.25,"Numerator":25.00,"Points":25,"DisplayPoints":25,"SourceRecordId":3,"RowId":null,"Path":"$.cveID"}],"RoundingDifference":0.00},"Tier":"urgent",
"Quality":{"Label":"supported","ContinuousCoverage":2,
"PresentProviders":["CISA_KEV","EPSS","NVD"],
"IntegrityIssues":[],
"TemporalEligible":[1,2,3],
"FreshnessFlags":[],
"Conflicts":[],
"Limitations":[],
"Flags":[]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":1,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":35.00,"Points":46.666666666666666666666666667,"DisplayPoints":46.67,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.001,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":0.04000,"Points":0.0533333333333333333333333333,"DisplayPoints":0.05,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],"RoundingDifference":0.00,
"PriorityRule":{"Code":"VerifiedKevPriorityOverride","SourceRecordId":3,"Detail":null},
"Reasons":[{"Code":"BothContinuousSignalsEligible","SourceRecordId":null,"Detail":null},
{"Code":"VerifiedKevPriorityOverride","SourceRecordId":3,"Detail":null},
{"Code":"WeightedScoreCalculated","SourceRecordId":null,"Detail":null}],"PriorityScore":46.72},
"Features":[{"Provider":"CISA_KEV","Feature":"K","RepresentativeId":3,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"CISA_KEV record 3, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Verified historical listing dated 2026-01-01. Listing does not establish current membership or exploitation onset. Provider state Valid."},
{"Provider":"EPSS","Feature":"E","RepresentativeId":2,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"EPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.001, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.001. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid."},
{"Provider":"NVD","Feature":"C","RepresentativeId":1,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"NVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 10 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 1. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid."}],
"Issues":[],
"Trace":[{"RecordId":1,"Feature":"C","Precision":"timestamp","Disposition":"selected",
"IssueIds":[],
"Rules":["cvss-v1","experimental-kev-weighted-v1","kev-rule-v1","weighted-v1"]},
{"RecordId":2,"Feature":"E","Precision":"day","Disposition":"selected",
"IssueIds":[],
"Rules":["epss-v1","experimental-kev-weighted-v1","kev-rule-v1","weighted-v1"]},
{"RecordId":3,"Feature":"K","Precision":"day","Disposition":"selected",
"IssueIds":[],
"Rules":["VerifiedKevPriorityOverride","experimental-kev-weighted-v1"]}],
"Guidance":[],"Numerical":"kev-rule-v1 uses relative weights 0.35 for C and 0.40 for E. 35.04000/0.75 displayed as 46.72 composite prioritization points. ToEven display residual 0.00.","Comparison":"Severity baseline 100/1 displayed as 100.00. Scaled EPSS baseline 0.100/1 displayed as 0.10. weighted-v1 35.04000/0.75 displayed as 46.72. Experimental experimental-kev-weighted-v1 60.04000/1.00 displayed as 60.04. Only the experimental comparison includes a listing term. Comparison points do not determine queue order.","Priority":"Verified historical listing activates the priority override without adding operational points.","Quality":"Both continuous features are eligible without material review flags.","Temporal":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.","Summary":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.\nCISA_KEV record 3, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Verified historical listing dated 2026-01-01. Listing does not establish current membership or exploitation onset. Provider state Valid.\nEPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.001, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.001. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid.\nNVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 10 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 1. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid.\nApplied threatfusion-pilot-v1 with fusion-1.\nkev-rule-v1 uses relative weights 0.35 for C and 0.40 for E. 35.04000/0.75 displayed as 46.72 composite prioritization points. ToEven display residual 0.00.\nSeverity baseline 100/1 displayed as 100.00. Scaled EPSS baseline 0.100/1 displayed as 0.10. weighted-v1 35.04000/0.75 displayed as 46.72. Experimental experimental-kev-weighted-v1 60.04000/1.00 displayed as 60.04. Only the experimental comparison includes a listing term. Comparison points do not determine queue order.\nUrgent (VerifiedKevPriorityOverride). Verified historical listing activates the priority override without adding operational points.\nSupported (evidence-coverage-v1). Both continuous features are eligible without material review flags."}
```

</details>

<details>
<summary>14. Approximate reconstruction excluding later retrieval</summary>

```json
{"SchemaVersion":1,"RendererVersion":"english-v1",
"Decision":{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"reconstruction"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":null,"Reason":null,"Mismatch":null},"C":0.9,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":null,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.6,"ListedByCutoff":null,"ListingDate":null,"ContinuousCoverage":2,
"Providers":[{"Code":"CISA_KEV","RecordCount":0,"State":"unknown","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,
"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":null,"Reason":null,"Mismatch":null}],
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":null,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,
"Metrics":[],"Cvss":null,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":null,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":["ApproximateRetrieval","HistoricalVisibilityUnknown","MutableStateIgnored"]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,
"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1",
"Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":60.0,"Denominator":1,"Score":60.0},
"Weighted":{"Model":"weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Operational":{"Model":"kev-rule-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":null,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":null,"Path":"$.epss"}],"RoundingDifference":0.0},"Tier":"standard",
"Quality":{"Label":"review","ContinuousCoverage":2,
"PresentProviders":["EPSS","NVD"],
"IntegrityIssues":[],
"TemporalEligible":[1,2],
"FreshnessFlags":[],
"Conflicts":[],
"Limitations":["ApproximateRetrieval","HistoricalVisibilityUnknown","MutableStateIgnored"],
"Flags":[{"Code":"ApproximateReconstruction","SourceRecordId":null,"Detail":null},
{"Code":"PreparationLimitation","SourceRecordId":null,"Detail":"ApproximateRetrieval"},
{"Code":"PreparationLimitation","SourceRecordId":null,"Detail":"HistoricalVisibilityUnknown"},
{"Code":"PreparationLimitation","SourceRecordId":null,"Detail":"MutableStateIgnored"}]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":null,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":null,"Path":"$.epss"}],"RoundingDifference":0.0,
"PriorityRule":{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"ApproximateReconstruction","SourceRecordId":null,"Detail":null},
{"Code":"BothContinuousSignalsEligible","SourceRecordId":null,"Detail":null},
{"Code":"EvidenceReviewRequired","SourceRecordId":null,"Detail":null},
{"Code":"PreparationLimitation","SourceRecordId":null,"Detail":"ApproximateRetrieval"},
{"Code":"PreparationLimitation","SourceRecordId":null,"Detail":"HistoricalVisibilityUnknown"},
{"Code":"PreparationLimitation","SourceRecordId":null,"Detail":"MutableStateIgnored"},
{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
{"Code":"UnknownLocalKevStatus","SourceRecordId":null,"Detail":null},
{"Code":"WeightedScoreCalculated","SourceRecordId":null,"Detail":null}],"PriorityScore":74.0},
"Features":[{"Provider":"CISA_KEV","Feature":"K","RepresentativeId":null,"State":"unknown","Eligible":false,
"Reasons":["NoLocalEvidence"],"Summary":"CISA_KEV has 0 local records and no representative. Listing status is unknown within this scope. Provider state Unknown."},
{"Provider":"EPSS","Feature":"E","RepresentativeId":2,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"EPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.6, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.6. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid."},
{"Provider":"NVD","Feature":"C","RepresentativeId":1,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"NVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid."}],
"Issues":[{"Id":"Scope/CISA_KEV/NoLocalEvidence","Category":"availability","Code":"NoLocalEvidence","Provider":"CISA_KEV","Feature":"K",
"Participants":[],"RepresentativeId":null,"Resolution":"unknown","FeatureEligible":false,"ScoreAvailable":true,"Quality":"review","Review":false,"Explanation":"Provider scope only. No additional evidence is inferred."},
{"Id":"Scope/history/ApproximateRetrieval","Category":"historical","Code":"ApproximateRetrieval","Provider":"Scope","Feature":"All",
"Participants":[],"RepresentativeId":null,"Resolution":"unknown","FeatureEligible":false,"ScoreAvailable":true,"Quality":"review","Review":true,"Explanation":"Historical availability cannot be established exactly."},
{"Id":"Scope/history/HistoricalVisibilityUnknown","Category":"historical","Code":"HistoricalVisibilityUnknown","Provider":"Scope","Feature":"All",
"Participants":[],"RepresentativeId":null,"Resolution":"unknown","FeatureEligible":false,"ScoreAvailable":true,"Quality":"review","Review":true,"Explanation":"Historical availability cannot be established exactly."},
{"Id":"Scope/history/MutableStateIgnored","Category":"historical","Code":"MutableStateIgnored","Provider":"Scope","Feature":"All",
"Participants":[],"RepresentativeId":null,"Resolution":"unknown","FeatureEligible":false,"ScoreAvailable":true,"Quality":"review","Review":true,"Explanation":"Historical availability cannot be established exactly."}],
"Trace":[{"RecordId":1,"Feature":"C","Precision":"timestamp","Disposition":"selected",
"IssueIds":[],
"Rules":["cvss-v1","experimental-kev-weighted-v1","kev-rule-v1","weighted-v1"]},
{"RecordId":2,"Feature":"E","Precision":"day","Disposition":"selected",
"IssueIds":[],
"Rules":["epss-v1","experimental-kev-weighted-v1","kev-rule-v1","weighted-v1"]}],
"Guidance":[{"Code":"Review","Suggestion":"Inspect the referenced issue and its recorded limitations."}],"Numerical":"kev-rule-v1 uses relative weights 0.35 for C and 0.40 for E. 55.500/0.75 displayed as 74.00 composite prioritization points. ToEven display residual 0.0.","Comparison":"Severity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline 60.0/1 displayed as 60.00. weighted-v1 55.500/0.75 displayed as 74.00. Experimental experimental-kev-weighted-v1 55.500/0.75 displayed as 74.00. Unknown listing status is omitted from the experimental denominator. Comparison points do not determine queue order.","Priority":"The eligible continuous score enters the normal review queue without an urgent assignment.","Quality":"Continuous coverage is complete but material evidence limitations require review.","Temporal":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Approximate reconstruction. Retrieval cannot prove commit time, historical visibility or normalization readiness.","Summary":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Approximate reconstruction. Retrieval cannot prove commit time, historical visibility or normalization readiness.\nCISA_KEV has 0 local records and no representative. Listing status is unknown within this scope. Provider state Unknown.\nEPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.6, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.6. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid.\nNVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid.\nApplied threatfusion-pilot-v1 with fusion-1.\nkev-rule-v1 uses relative weights 0.35 for C and 0.40 for E. 55.500/0.75 displayed as 74.00 composite prioritization points. ToEven display residual 0.0.\nSeverity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline 60.0/1 displayed as 60.00. weighted-v1 55.500/0.75 displayed as 74.00. Experimental experimental-kev-weighted-v1 55.500/0.75 displayed as 74.00. Unknown listing status is omitted from the experimental denominator. Comparison points do not determine queue order.\nStandard (StandardQueue). The eligible continuous score enters the normal review queue without an urgent assignment.\nReview (evidence-coverage-v1). Continuous coverage is complete but material evidence limitations require review.\nScope/CISA_KEV/NoLocalEvidence \u2014 Provider scope only. No additional evidence is inferred.\nScope/history/ApproximateRetrieval \u2014 Historical availability cannot be established exactly.\nScope/history/HistoricalVisibilityUnknown \u2014 Historical availability cannot be established exactly.\nScope/history/MutableStateIgnored \u2014 Historical availability cannot be established exactly."}
```

</details>

<details>
<summary>15. Experimental KEV comparison with override disabled</summary>

```json
{"SchemaVersion":1,"RendererVersion":"english-v1",
"Decision":{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0.9,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.6,"ListedByCutoff":true,"ListingDate":"2026-01-01","ContinuousCoverage":2,
"Providers":[{"Code":"CISA_KEV","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":3,
"Reasons":[]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,
"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,
"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,
"Metrics":[],"Cvss":null,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":3,"SourceId":3,"Code":"CISA_KEV","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","ComputedHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-01-01","EffectiveAge":null,"EffectiveAgeDays":160,
"Metrics":[],"Cvss":null,"Epss":null,
"Kev":{"CveId":"CVE-2021-44228","DateAdded":"2026-01-01","Vendor":"Example","Product":"Widget","Ransomware":"Unknown","DatePath":"$.dateAdded","IdentityPath":"$.cveID","VendorPath":"$.vendorProject","ProductPath":"$.product","RansomwarePath":"$.knownRansomwareCampaignUse"},"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"continuous-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":false,
"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1",
"Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":60.0,"Denominator":1,"Score":60.0},
"Weighted":{"Model":"weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Operational":{"Model":"kev-rule-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":80.500,"Denominator":1.00,"Score":80.5},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.35,"Numerator":31.500,"Points":31.5,"DisplayPoints":31.5,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.4,"Numerator":24.000,"Points":24.0,"DisplayPoints":24.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"},
{"Signal":"K","Availability":"valid","Value":1,"Weight":0.25,"EffectiveWeight":0.25,"Numerator":25.00,"Points":25,"DisplayPoints":25,"SourceRecordId":3,"RowId":null,"Path":"$.cveID"}],"RoundingDifference":0.0},"Tier":"standard",
"Quality":{"Label":"supported","ContinuousCoverage":2,
"PresentProviders":["CISA_KEV","EPSS","NVD"],
"IntegrityIssues":[],
"TemporalEligible":[1,2,3],
"FreshnessFlags":[],
"Conflicts":[],
"Limitations":[],
"Flags":[]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],"RoundingDifference":0.0,
"PriorityRule":{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"BothContinuousSignalsEligible","SourceRecordId":null,"Detail":null},
{"Code":"KevOverrideDisabled","SourceRecordId":3,"Detail":null},
{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
{"Code":"WeightedScoreCalculated","SourceRecordId":null,"Detail":null}],"PriorityScore":74.0},
"Features":[{"Provider":"CISA_KEV","Feature":"K","RepresentativeId":3,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"CISA_KEV record 3, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Verified historical listing dated 2026-01-01. Listing does not establish current membership or exploitation onset. Provider state Valid."},
{"Provider":"EPSS","Feature":"E","RepresentativeId":2,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"EPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.6, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.6. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid."},
{"Provider":"NVD","Feature":"C","RepresentativeId":1,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"NVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid."}],
"Issues":[],
"Trace":[{"RecordId":1,"Feature":"C","Precision":"timestamp","Disposition":"selected",
"IssueIds":[],
"Rules":["cvss-v1","experimental-kev-weighted-v1","kev-rule-v1","weighted-v1"]},
{"RecordId":2,"Feature":"E","Precision":"day","Disposition":"selected",
"IssueIds":[],
"Rules":["epss-v1","experimental-kev-weighted-v1","kev-rule-v1","weighted-v1"]},
{"RecordId":3,"Feature":"K","Precision":"day","Disposition":"selected",
"IssueIds":[],
"Rules":["experimental-kev-weighted-v1"]}],
"Guidance":[],"Numerical":"kev-rule-v1 uses relative weights 0.35 for C and 0.40 for E. 55.500/0.75 displayed as 74.00 composite prioritization points. ToEven display residual 0.0.","Comparison":"Severity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline 60.0/1 displayed as 60.00. weighted-v1 55.500/0.75 displayed as 74.00. Experimental experimental-kev-weighted-v1 80.500/1.00 displayed as 80.50. Only the experimental comparison includes a listing term. Comparison points do not determine queue order.","Priority":"The eligible continuous score enters the normal review queue without an urgent assignment. The override is disabled. The verified positive remains evidence.","Quality":"Both continuous features are eligible without material review flags.","Temporal":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.","Summary":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.\nCISA_KEV record 3, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Verified historical listing dated 2026-01-01. Listing does not establish current membership or exploitation onset. Provider state Valid.\nEPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.6, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.6. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid.\nNVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid.\nApplied continuous-v1 with fusion-1.\nkev-rule-v1 uses relative weights 0.35 for C and 0.40 for E. 55.500/0.75 displayed as 74.00 composite prioritization points. ToEven display residual 0.0.\nSeverity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline 60.0/1 displayed as 60.00. weighted-v1 55.500/0.75 displayed as 74.00. Experimental experimental-kev-weighted-v1 80.500/1.00 displayed as 80.50. Only the experimental comparison includes a listing term. Comparison points do not determine queue order.\nStandard (StandardQueue). The eligible continuous score enters the normal review queue without an urgent assignment. The override is disabled. The verified positive remains evidence.\nSupported (evidence-coverage-v1). Both continuous features are eligible without material review flags."}
```

</details>

<details>
<summary>16. Equal-weight continuous policy</summary>

```json
{"SchemaVersion":1,"RendererVersion":"english-v1",
"Decision":{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0.9,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.6,"ListedByCutoff":true,"ListingDate":"2026-01-01","ContinuousCoverage":2,
"Providers":[{"Code":"CISA_KEV","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":3,
"Reasons":[]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,
"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],
"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,
"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,
"Metrics":[],"Cvss":null,
"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":3,"SourceId":3,"Code":"CISA_KEV","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","ComputedHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-01-01","EffectiveAge":null,"EffectiveAgeDays":160,
"Metrics":[],"Cvss":null,"Epss":null,
"Kev":{"CveId":"CVE-2021-44228","DateAdded":"2026-01-01","Vendor":"Example","Product":"Widget","Ransomware":"Unknown","DatePath":"$.dateAdded","IdentityPath":"$.cveID","VendorPath":"$.vendorProject","ProductPath":"$.product","RansomwarePath":"$.knownRansomwareCampaignUse"},"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"equal-v1","CvssWeight":0.5,"EpssWeight":0.5,"KevOverride":true,
"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1",
"Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":60.0,"Denominator":1,"Score":60.0},
"Weighted":{"Model":"weighted-v1","Numerator":75.00,"Denominator":1.0,"Score":75.0},
"Operational":{"Model":"kev-rule-v1","Numerator":75.00,"Denominator":1.0,"Score":75.0},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":80.500,"Denominator":1.00,"Score":80.5},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.35,"Numerator":31.500,"Points":31.5,"DisplayPoints":31.5,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.4,"Numerator":24.000,"Points":24.0,"DisplayPoints":24.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"},
{"Signal":"K","Availability":"valid","Value":1,"Weight":0.25,"EffectiveWeight":0.25,"Numerator":25.00,"Points":25,"DisplayPoints":25,"SourceRecordId":3,"RowId":null,"Path":"$.cveID"}],"RoundingDifference":0.0},"Tier":"urgent",
"Quality":{"Label":"supported","ContinuousCoverage":2,
"PresentProviders":["CISA_KEV","EPSS","NVD"],
"IntegrityIssues":[],
"TemporalEligible":[1,2,3],
"FreshnessFlags":[],
"Conflicts":[],
"Limitations":[],
"Flags":[]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.5,"EffectiveWeight":0.5,"Numerator":45.00,"Points":45.0,"DisplayPoints":45.0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.5,"EffectiveWeight":0.5,"Numerator":30.00,"Points":30.0,"DisplayPoints":30.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],"RoundingDifference":0.0,
"PriorityRule":{"Code":"VerifiedKevPriorityOverride","SourceRecordId":3,"Detail":null},
"Reasons":[{"Code":"BothContinuousSignalsEligible","SourceRecordId":null,"Detail":null},
{"Code":"VerifiedKevPriorityOverride","SourceRecordId":3,"Detail":null},
{"Code":"WeightedScoreCalculated","SourceRecordId":null,"Detail":null}],"PriorityScore":75.0},
"Features":[{"Provider":"CISA_KEV","Feature":"K","RepresentativeId":3,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"CISA_KEV record 3, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Verified historical listing dated 2026-01-01. Listing does not establish current membership or exploitation onset. Provider state Valid."},
{"Provider":"EPSS","Feature":"E","RepresentativeId":2,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"EPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.6, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.6. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid."},
{"Provider":"NVD","Feature":"C","RepresentativeId":1,"State":"valid","Eligible":true,
"Reasons":[],"Summary":"NVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid."}],
"Issues":[],
"Trace":[{"RecordId":1,"Feature":"C","Precision":"timestamp","Disposition":"selected",
"IssueIds":[],
"Rules":["cvss-v1","experimental-kev-weighted-v1","kev-rule-v1","weighted-v1"]},
{"RecordId":2,"Feature":"E","Precision":"day","Disposition":"selected",
"IssueIds":[],
"Rules":["epss-v1","experimental-kev-weighted-v1","kev-rule-v1","weighted-v1"]},
{"RecordId":3,"Feature":"K","Precision":"day","Disposition":"selected",
"IssueIds":[],
"Rules":["VerifiedKevPriorityOverride","experimental-kev-weighted-v1"]}],
"Guidance":[],"Numerical":"kev-rule-v1 uses relative weights 0.5 for C and 0.5 for E. 75.00/1.0 displayed as 75.00 composite prioritization points. ToEven display residual 0.0.","Comparison":"Severity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline 60.0/1 displayed as 60.00. weighted-v1 75.00/1.0 displayed as 75.00. Experimental experimental-kev-weighted-v1 80.500/1.00 displayed as 80.50. Only the experimental comparison includes a listing term. Comparison points do not determine queue order.","Priority":"Verified historical listing activates the priority override without adding operational points.","Quality":"Both continuous features are eligible without material review flags.","Temporal":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.","Summary":"CVE-2021-44228 through 2026-06-10T12:00:00.0000000\u002B00:00 inclusive. Observed within the captured local scope.\nCISA_KEV record 3, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Verified historical listing dated 2026-01-01. Listing does not establish current membership or exploitation onset. Provider state Valid.\nEPSS record 2, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit probability 0.6, percentile 0.85, score day 2026-06-09, age 1 days, limit 7. Eligible E = 0.6. Score day precedes retrieval and ID. Percentile is separate context. Provider state Valid.\nNVD record 1, retrieved 2026-06-10T12:00:00.0000000\u002B00:00, Selected. Audit CVSS 3.1 base 9 of 10 at $.metrics.cvssMetricV31[0], contributor alpha, type Primary. Base divided by ten yields C = 0.9. Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores. Provider state Valid.\nApplied equal-v1 with fusion-1.\nkev-rule-v1 uses relative weights 0.5 for C and 0.5 for E. 75.00/1.0 displayed as 75.00 composite prioritization points. ToEven display residual 0.0.\nSeverity baseline 90.0/1 displayed as 90.00. Scaled EPSS baseline 60.0/1 displayed as 60.00. weighted-v1 75.00/1.0 displayed as 75.00. Experimental experimental-kev-weighted-v1 80.500/1.00 displayed as 80.50. Only the experimental comparison includes a listing term. Comparison points do not determine queue order.\nUrgent (VerifiedKevPriorityOverride). Verified historical listing activates the priority override without adding operational points.\nSupported (evidence-coverage-v1). Both continuous features are eligible without material review flags."}
```

</details>

## 23. Complete test inventory

FusionExplanationTests contains 24 permanent cases. All use actual preparation and scoring. Negative tests alter copies of otherwise valid results.

| Method | Cases | Scope |
|---|---:|---|
| DecisionsAndTrace | 16 | All section 22 fixtures, labels, tiers, dispositions, issue references, contribution and rule lineage, raw payload exclusion and prohibited interpretations |
| ExactResults | 1 | 74.00, 80.50, exact ratios, equal policy, zero, midpoint and residual |
| IncompleteListingCases | 1 | Urgent review obligation, disabled override with zero or one continuous feature, local unknown and historical semantics |
| ComparableGroups | 1 | Disputed EPSS representative, CVSS paths, retained positive and independent NVD/EPSS conflict groups |
| NeutralDifferences | 1 | Mixed versions, older revisions, same-day corrections, earlier days, high C and low E |
| SingleRecordProblems | 1 | Metric, EPSS and snapshot mismatches, ownership, linkage, digests, chronology, normalization and stale guidance |
| HistoricalScope | 1 | Historical limitations, date precision, absent normalization IDs and complete post-cutoff exclusion |
| RejectsBrokenReferences | 1 | Forged rule and contribution references, inconsistent labels and tiers, cancellation |
| RepeatableAndForwardCompatible | 1 | Unknown code preservation, fa-IR, permutation, stable IDs, repeated output and no mutation |

## 24. Build and regression results

Both ThreatusionProj.csproj and tests/ThreatusionProj.Tests/ThreatusionProj.Tests.csproj were built explicitly in Release with --no-restore -p:DebugType=None -p:UseAppHost=false. Each build finished with zero warnings and errors. The full test project ran in Release with --no-build --no-restore after removing the temporary diagnostic exporter. THREATFUSION_LOCAL_TEST was disabled.

| Total | Passed | Failed | Skipped | New | Verified JSON outputs |
|---:|---:|---:|---:|---:|---:|
| 256 | 254 | 0 | 2 | 24 | 16 |

Existing local Swagger assertions verified 28 operations. The offline snapshot test found zero pending relational changes. No previous test was edited. The two skipped PostgresNormalizationTests cases were FailureAfterSaveRollsBackSnapshot and ConcurrentCommitsAndReplay. The diagnostic blocks were parsed and compared with the original exports after removing inserted line breaks.

## 25. Scientific and technical limitations

Traceability does not establish predictive accuracy. Quality is qualitative, not statistical confidence. Weights remain experimental. CVSS severity and EPSS probability measure different concepts. CVSS rescaling cannot harmonize versions. No independent vector-to-base validation is performed. Historical listing does not establish current membership and local silence is unknown. Digest agreement cannot authenticate a publisher. Templates explain recorded decisions and cannot recover missing facts. Conflict detail depends on Phase 5C. Historical reconstruction is approximate. The reported deployment was not inspected. PostgreSQL isolation, concurrency, rollback and append-only guarantees remain unverified. Scientific ranking evaluation is pending. Asset exposure and business impact are outside the model.

## 26. Remaining technical debt

The graph may omit exact unmatched typed paths, original malformed fields and pairwise differences within revision groups. The analyzer reports available participants without inventing missing values. Diagnostic output repeats selected context for readability. Measure response sizes and review unknown future codes before exposing the result. A trusted producer and retained release artifacts are prerequisites for reliable replay.

## 27. Readiness assessment for Phase 5F

The pure explanation boundary is available for review with stable references and versioned templates. Future integration must address authorization, durable snapshot encoding, atomic writes, version retention and isolated PostgreSQL verification. No Phase 5F implementation has begun.

## 28. Scope compliance

No live database or provider access, secret inspection, schema changes, migration, persistence, API, orchestration, package installation, model changes, scoring or queue changes, selection changes, ingestion or normalization edits, AI renderer, application shutdown, Rider edits, commit or push. Phase 5F requires explicit approval.
