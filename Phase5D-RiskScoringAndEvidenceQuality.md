# Phase 5D — Risk scoring and evidence quality

Final Phase 5D review correction. This supersedes the earlier amendment tying quality to an enabled override. With fewer than two eligible continuous inputs, a verified historical KEV positive always gives review quality. Without that positive, quality is insufficient. Complete coverage gives supported unless material limitations require review. Preserve flags in every case. The switch changes priority only. A disabled override with incomplete coverage and a verified listing therefore yields insufficient tier, null score and review quality. Midpoint-to-even remains binding.

KEV changes no operational points. Section 5B's separate experimental comparison uses weights 0.35, 0.40 and 0.25, requires eligible C and E and includes K only for verified positives. Unknown status omits K from both sums. Negative membership remains unsupported. Operational ranking uses descending exact ratios within tiers and ordinal CVE ties.

### Earlier amendment (quality rule superseded)

Approved Phase 5D amendment (2026-12-30). Round final scores to two decimals using MidpointRounding.ToEven, retaining section 5 and superseding the AwayFromZero suggestion. Section 7's blanket insufficient label for numerical abstention is superseded. With incomplete coverage, a verified positive and enabled KEV override supply an actionable basis for urgent, null score and review. Otherwise incomplete coverage means insufficient tier and quality. This supersedes the earlier suggestion to grant review on a disabled override. Retain the listing regardless. Complete continuous evidence without material limitations is supported irrespective of tier. KEV never changes numerical points.

### Historical rationale (superseded proposals)

## Midpoint rounding

Phase5A-DataFusionArchitecture.md section 5 specifies midpoint-to-even for displayed totals. The Phase 5B.1 amendment does not replace it. Phase 5D section 8 recommends AwayFromZero. Both fit numeric(5,2), but the stored result can differ.

For eligible synthetic C = 0 and E = 0.00009375, the pilot formula gives exactly 0.005 points. ToEven yields 0.00 and AwayFromZero yields 0.01. The difference affects the displayed score, contribution reconciliation and future reproducibility. Recommend retaining ToEven and pinning the choice in the versioned snapshot.

## Quality during numerical abstention

Phase 5A section 7 proposes insufficient for abstention. Section 12 explicitly describes numerical abstention with verified KEV and incomplete coverage. Phase 5D section 11 proposes review when that positive supplies an independent actionable basis. The distinction matters for KEV-only and either single-signal plus KEV cases.

The initial proposal retained review even with the override disabled. That proposal is superseded because disabled KEV cannot justify an operational decision.

The final correction at the top and section 14 govern this unreleased pilot. The prior disablement rationale is retained for history only.

## 1. Executive summary

The synchronous scoring boundary accepts a Phase 5C vector and a registered experimental policy. It returns two ranking baselines, a composite prioritization score, a queue decision and qualitative evidence support. The approved KEV rule can make an unscored case urgent. Disabling the override preserves review quality for an incomplete listed case. The independent experimental comparator never determines priority or quality.

## 2. Existing implementation analysis

FusionContracts.cs separates nullable eligible C and E from populated audit representatives. FusionExtractor.cs checks raw bytes and dates. NvdMetrics.cs selects valid base metrics and FusionPreparer.cs records representatives, dispositions, conflicts and freshness. A disputed KEV date can retain a true listing and a null date. IFusionEvidenceReader and Infrastructure/Repositories/FusionEvidenceReader.cs remain upstream. The engine never invokes them. The Phase 5A amendment governs the arithmetic and precedence, Phase 5B.1 and 5B.2 define persistence constraints, and Phase 5C defines admissibility. FusionPreparationTests supplies synthetic builders. FusionEvidenceReaderTests and FusionModelTests continue to check translation and schema compatibility.

## 3. Files created and modified

New files under Application/Fusion are FusionScoringPolicy.cs, ScoringInput.cs, EvidenceQualityEvaluator.cs FusionScoringEngine.cs and OperationalQueue.cs. Added tests/ThreatusionProj.Tests/FusionScoringTests.cs. Appended Phase5A-DataFusionArchitecture.md and updated this review. No service registration is required for a pure static computation.

## 4. Component responsibilities

FusionPolicyCatalog validates and resolves immutable policy records. ScoringInput checks internal consistency and returns an ordered copy. FusionScoringEngine.Score computes the models, contributions and rule. EvidenceQualityEvaluator maps evidence flags independently of score magnitude. The public call is `FusionScoringEngine.Score(features, FusionPolicyCatalog.Pilot, token)`.

## 5. Component and decision flows

```mermaid
flowchart LR
  Policy --> Catalog[FusionPolicyCatalog]
  Catalog --> Validate[ScoringInput]
  PreparedFeatures --> Validate
  Validate --> Engine[FusionScoringEngine]
  Engine --> Models[Operational and comparison models]
  Engine --> Rule[Priority rule]
  Engine --> Quality[EvidenceQualityEvaluator]
  Models --> Result[FusionScoringResult]
  Rule --> Result
  Quality --> Result
```

```mermaid
flowchart TD
  V{Valid contract?} -->|No| Reject[ArgumentException]
  V -->|Yes| C{Both signals?}
  C -->|Yes| S[Weighted score]
  C -->|No| N[Null score]
  S --> K{Verified listing and enabled?}
  N --> K
  K -->|Yes| U[Urgent]
  K -->|No| B{Score available?}
  B -->|Yes| Standard
  B -->|No| Insufficient
```

## 6. Immutable policy definition

Actual pilot snapshot from the fixture serializer follows. Identifiers bind to code in this release. Freshness uses the existing record. The other catalog versions are equal-v1 (0.5 and 0.5), scaled-v1 (35 and 40) and continuous-v1 (pilot weights, override disabled). All are experimental.

```json
{
  "PolicyVersion": "threatfusion-pilot-v1",
  "CvssWeight": 0.35,
  "EpssWeight": 0.4,
  "KevOverride": true,
  "Freshness": {
    "EpssDays": 7,
    "NvdReviewDays": 90,
    "KevReviewDays": 90
  },
  "EngineVersion": "fusion-1",
  "SchemaVersion": 1,
  "CvssModel": "cvss-v1",
  "EpssModel": "epss-v1",
  "WeightedModel": "weighted-v1",
  "OperationalModel": "kev-rule-v1",
  "QualityRules": "evidence-coverage-v1",
  "Comparison": {
    "Model": "experimental-kev-weighted-v1",
    "CvssWeight": 0.35,
    "EpssWeight": 0.4,
    "KevWeight": 0.25
  },
  "RequiredCoverage": 2,
  "Scale": 2,
  "Rounding": "toEven",
  "Experimental": true
}
```

## 7. Policy validation

Phase 5D remains unapproved and uncommitted with no assessment writer. Treat these changes as corrections to unreleased v1 definitions. No live database was inspected. The exact catalog match now binds evidence-coverage-v1 and the immutable comparison definition, rejecting any altered weight or rule under the same ID. Once released or persisted, changed definitions require new IDs.

Only exact registered records pass, including version, engine, schema, all model IDs, experimental flag, coverage two, rule configuration, thresholds, quality mapping and rounding. Each positive weight is at most 100 with at most six fractional places. Day thresholds must be integers from 0 to 3650. These arithmetic safety bounds do not authorize arbitrary combinations. Only the registered 7/90/90 settings currently pass. Returning the catalog entry normalizes equivalent decimal scales. A content change requires a new release identity. A future writer must enforce one canonical digest per version against an immutable release registry and archive the executable. No hash is calculated here.

## 8. Mathematical model definitions

Let D = wc + we. Pilot D = 0.75. Model identifiers are in the snapshot.

| Model | Unrounded points | Eligibility |
|---|---|---|
| A, severity baseline | 100 C | C present |
| B, probability-based ranking baseline | 100 E | E present |
| C, weighted | 100 (wc C + we E) / D | Both present |
| D, operational | Identical to C | Same score gate, independent KEV rule |

**Separate experimental model experimental-kev-weighted-v1.** With both eligible signals the exact numerator is 100 × (0.35 C + 0.40 E + 0.25) and denominator 1.00 for a verified positive. Otherwise unknown listing status gives numerator 100 × (0.35 C + 0.40 E) and denominator 0.75. Both branches abstain without C or E, leaving the configured comparison denominator but null numerator, contributions in points, residual and score. There is no K = 0. A verified positive with disputed date retains K. The comparison uses its own fixed policy weights even under equal-v1 or scaled-v1. Its C, E and optional K terms use the same contribution and residual rules with its own denominator. The K path identifies the retained listing entry and its representative record. All listing alternatives remain in Features.

The scaled EPSS baseline is a ranking display. Percentile never enters the arithmetic.

## 9. Missing data and eligibility

Only C and E are mathematical operands. Zero counts as present. Missing, stale, invalid or blocked signals cannot be replaced with representative values. No single-input renormalization occurs. Provider and representative fields must agree with the vector. The validator checks coverage, ranges, input precision, freshness settings, linked IDs, selected dispositions, effective times, integrity metadata, extraction mode and raw-to-eligible consistency. Contradictions fail explicitly. The scorer cannot authenticate a fabricated but internally consistent graph without the original trusted producer. It never reselects evidence.

## 10. Decimal arithmetic and rounding

Use decimal throughout. Eligible C has up to three fractional places and E up to ten. Weight bounds keep products well within decimal capacity. Store the exact point numerator and denominator for each model, divide before display and round once to two decimals using ToEven. The pilot maps 0.005 to 0.00 and 0.015 to 0.02. A rounded zero remains eligible. Ranking consumers can compare exact ratios without relying on rounded ties.

OperationalQueue.Compare implements urgent, standard, insufficient ordering. Within a tier, scored precedes unscored and higher exact ratios come first by comparing right numerator × left denominator against left numerator × right denominator. Equal ratios and two nulls use ascending ordinal canonical CVE. Unscored urgent cases retain the same urgent review obligation. The comparison ignores experimental points.

## 11. Contributions

C then E contribute 100 wc C / D and 100 we E / D. The normalized weights are explanatory. Repeating quotients retain decimal precision and the exact numerators share the weighted denominator. DisplayPoints rounds separately for presentation. RoundingDifference equals displayed score minus the sum of displayed contributions. For C = 0.1 and E = 0.000125 the components display 4.67 and 0.01 against 4.67 total, leaving −0.01. No component is adjusted. Both point amounts and the residual are null on abstention. Each record includes availability, input, weight, source ID, row ID when available and path. KEV contributes no points.

## 12. KEV override

An admissible verified historical positive and enabled override are both required. A disputed date retains the positive and a review flag. Ordinary silence is unknown. A failed hash or future observation supplies no qualifying positive. Disabling the override leaves the numerical outputs unchanged and preserves KEV provenance.

## 13. Complete priority decision table

C and E below indicate eligibility. K indicates verified listing. A dash means no eligible value or no verified positive. Standard means the normal queue and says nothing about safety.

| C | E | K | Score | Enabled | Disabled |
|---|---|---|---|---|---|
| – | – | – | null | insufficient | insufficient |
| yes | – | – | null | insufficient | insufficient |
| – | yes | – | null | insufficient | insufficient |
| yes | yes | – | weighted | standard | standard |
| – | – | yes | null | urgent | insufficient |
| yes | – | yes | null | urgent | insufficient |
| – | yes | yes | null | urgent | insufficient |
| yes | yes | yes | weighted | urgent | standard |

## 14. Evidence quality decision table

Evaluate rows in order. Verified KEV is independent of override settings. Neither numerical magnitude nor the priority label is an input.

| Continuous coverage | Verified KEV | Material flags | Quality |
|---|---|---|---|
| 0 or 1 | No | Any | insufficient, retain flags |
| 0 or 1 | Yes | Any | review |
| 2 | Either | Yes | review |
| 2 | Either | No | supported |

The dimensions retain provider presence, integrity failures, temporally eligible IDs, freshness flags, conflicts and limitations. Integrity failures, invalid schema or chronology, identity contradictions, normalization gaps, disputed evidence, reconstruction, unknown codes and non-alternate freshness warnings require review with complete coverage and remain flagged with incomplete coverage. Stale excluded EPSS is flagged even if a newer value exists. Valid alternatives including older retrievals alone, lower metric precedence, missing local evidence and absent metrics alone do not trigger review. The evidence vector retains even nonmaterial dispositions.

## 15. Structured scoring reasons

Reasons are distinct and sorted by ordinal code, source ID and ordinal detail. BothContinuousSignalsEligible and WeightedScoreCalculated mark successful fusion. MissingEligibleCvss, MissingEligibleEpss and InsufficientContinuousCoverage explain abstention. VerifiedKevPriorityOverride, StandardQueue or InsufficientContinuousCoverage supplies the applied priority rule. KevOverrideDisabled and UnknownLocalKevStatus retain context. EvidenceReviewRequired denotes primary review. Quality flags map exact Phase 5C codes to MaterialIntegrityIssue, MaterialEvidenceConflict, IdentityIssue, InvalidEvidence, UnavailableEvidence, RetrievalReview or StaleEvidence. ApproximateReconstruction, PreparationLimitation and IncompleteCoverageWithVerifiedKev describe other limitations. UnrecognizedLimitation preserves unexpected codes conservatively.

## 16. Immutable result contract

The result embeds the ordered immutable PreparedFeatures including request identity, cutoff, mode, evidence and limitations. It includes the registered snapshot, four primary ModelScore records and ExperimentalKevWeighted with its own Result, Contributions and RoundingDifference, PriorityScore, Tier, Quality, contributions, display residual, priority rule and reasons. Candidate references resolve by RecordId. The original arrays remain unchanged. No clock or generated identifier is needed. Compare serialized content rather than array reference identity.

## 17. Persistence compatibility

FusionAssessmentConfiguration accepts urgent with or without a score, standard only with a score and insufficient only without one. Scores fit numeric(5,2). Map enums to lowercase names explicitly when writing future tiers, quality, modes and FusionAssessmentEvidence dispositions. Keep the original child identity per assessment and source. Example JSON is a diagnostic representation, not the canonical persistence encoding. PolicyHash, Fingerprint, ResultHash, generation time and writes remain deferred.

## 18. Complete synthetic worked examples

These fourteen outputs were serialized from the actual Phase 5C fixture builders and scoring calls using System.Text.Json with camel-case enum names. All evidence, identifiers and values are synthetic. JSON numeric formatting may omit trailing zeros. Examples demonstrate arithmetic and traceability only.

<details>
<summary>1. All providers — operational 74.00, experimental 80.50, urgent, supported</summary>

```json
{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0.9,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.6,"ListedByCutoff":true,"ListingDate":"2026-01-01","ContinuousCoverage":2,
"Providers":[{"Code":"CISA_KEV","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":3,
"Reasons":[]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,"Metrics":[],"Cvss":null,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":3,"SourceId":3,"Code":"CISA_KEV","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","ComputedHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-01-01","EffectiveAge":null,"EffectiveAgeDays":160,"Metrics":[],"Cvss":null,"Epss":null,"Kev":{"CveId":"CVE-2021-44228","DateAdded":"2026-01-01","Vendor":"Example","Product":"Widget","Ransomware":"Unknown","DatePath":"$.dateAdded","IdentityPath":"$.cveID","VendorPath":"$.vendorProject","ProductPath":"$.product","RansomwarePath":"$.knownRansomwareCampaignUse"},"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1","Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":60.0,"Denominator":1,"Score":60.0},
"Weighted":{"Model":"weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Operational":{"Model":"kev-rule-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":80.500,"Denominator":1.00,"Score":80.5},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.35,"Numerator":31.500,"Points":31.5,"DisplayPoints":31.5,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.4,"Numerator":24.000,"Points":24.0,"DisplayPoints":24.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"},
{"Signal":"K","Availability":"valid","Value":1,"Weight":0.25,"EffectiveWeight":0.25,"Numerator":25.00,"Points":25,"DisplayPoints":25,"SourceRecordId":3,"RowId":null,"Path":"$.cveID"}],
"RoundingDifference":0.0},
"Tier":"urgent",
"Quality":{"Label":"supported","ContinuousCoverage":2,"PresentProviders":["CISA_KEV","EPSS","NVD"],"IntegrityIssues":[],"TemporalEligible":[1,2,3],"FreshnessFlags":[],"Conflicts":[],
"Limitations":[],"Flags":[]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],
"RoundingDifference":0.0,
"PriorityRule":{"Code":"VerifiedKevPriorityOverride","SourceRecordId":3,"Detail":null},
"Reasons":[{"Code":"BothContinuousSignalsEligible","SourceRecordId":null,"Detail":null},
{"Code":"VerifiedKevPriorityOverride","SourceRecordId":3,"Detail":null},
{"Code":"WeightedScoreCalculated","SourceRecordId":null,"Detail":null}],
"PriorityScore":74.0}
```

</details>

<details>
<summary>2. Unknown KEV — operational 74.00, experimental 74.00, standard, supported</summary>

```json
{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0.9,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.6,"ListedByCutoff":null,"ListingDate":null,"ContinuousCoverage":2,
"Providers":[{"Code":"CISA_KEV","RecordCount":0,"State":"unknown","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,"Metrics":[],"Cvss":null,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1","Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":60.0,"Denominator":1,"Score":60.0},
"Weighted":{"Model":"weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Operational":{"Model":"kev-rule-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],
"RoundingDifference":0.0},
"Tier":"standard",
"Quality":{"Label":"supported","ContinuousCoverage":2,"PresentProviders":["EPSS","NVD"],"IntegrityIssues":[],"TemporalEligible":[1,2],"FreshnessFlags":[],"Conflicts":[],
"Limitations":[],"Flags":[]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],
"RoundingDifference":0.0,
"PriorityRule":{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"BothContinuousSignalsEligible","SourceRecordId":null,"Detail":null},
{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
{"Code":"UnknownLocalKevStatus","SourceRecordId":null,"Detail":null},
{"Code":"WeightedScoreCalculated","SourceRecordId":null,"Detail":null}],
"PriorityScore":74.0}
```

</details>

<details>
<summary>3. CVSS only — operational null, experimental null, insufficient, insufficient</summary>

```json
{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0.9,"Epss":null,"ScoreDate":null,"E":null,"ListedByCutoff":null,"ListingDate":null,"ContinuousCoverage":1,
"Providers":[{"Code":"CISA_KEV","RecordCount":0,"State":"unknown","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"EPSS","RecordCount":0,"State":"missing","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1","Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":null,"Denominator":1,"Score":null},
"Weighted":{"Model":"weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Operational":{"Model":"kev-rule-v1","Numerator":null,"Denominator":0.75,"Score":null},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"missing","Value":null,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null}],
"RoundingDifference":null},
"Tier":"insufficient",
"Quality":{"Label":"insufficient","ContinuousCoverage":1,"PresentProviders":["NVD"],"IntegrityIssues":[],"TemporalEligible":[1],"FreshnessFlags":[],"Conflicts":[],
"Limitations":[],"Flags":[]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"missing","Value":null,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null}],
"RoundingDifference":null,
"PriorityRule":{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
{"Code":"MissingEligibleEpss","SourceRecordId":null,"Detail":null},
{"Code":"UnknownLocalKevStatus","SourceRecordId":null,"Detail":null}],
"PriorityScore":null}
```

</details>

<details>
<summary>4. EPSS only — operational null, experimental null, insufficient, insufficient</summary>

```json
{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"Cvss":null,"C":null,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.6,"ListedByCutoff":null,"ListingDate":null,"ContinuousCoverage":1,
"Providers":[{"Code":"CISA_KEV","RecordCount":0,"State":"unknown","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":0,"State":"missing","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]}],
"Candidates":[{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,"Metrics":[],"Cvss":null,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1","Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":null,"Denominator":1,"Score":null},
"EpssBaseline":{"Model":"epss-v1","Numerator":60.0,"Denominator":1,"Score":60.0},
"Weighted":{"Model":"weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Operational":{"Model":"kev-rule-v1","Numerator":null,"Denominator":0.75,"Score":null},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Contributions":[{"Signal":"C","Availability":"missing","Value":null,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],
"RoundingDifference":null},
"Tier":"insufficient",
"Quality":{"Label":"insufficient","ContinuousCoverage":1,"PresentProviders":["EPSS"],"IntegrityIssues":[],"TemporalEligible":[2],"FreshnessFlags":[],"Conflicts":[],
"Limitations":[],"Flags":[]},
"Contributions":[{"Signal":"C","Availability":"missing","Value":null,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],
"RoundingDifference":null,
"PriorityRule":{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
{"Code":"MissingEligibleCvss","SourceRecordId":null,"Detail":null},
{"Code":"UnknownLocalKevStatus","SourceRecordId":null,"Detail":null}],
"PriorityScore":null}
```

</details>

<details>
<summary>5. KEV only — operational null, experimental null, urgent, review</summary>

```json
{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"Cvss":null,"C":null,"Epss":null,"ScoreDate":null,"E":null,"ListedByCutoff":true,"ListingDate":"2026-01-01","ContinuousCoverage":0,
"Providers":[{"Code":"CISA_KEV","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":3,
"Reasons":[]},
{"Code":"EPSS","RecordCount":0,"State":"missing","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"NVD","RecordCount":0,"State":"missing","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]}],
"Candidates":[{"RecordId":3,"SourceId":3,"Code":"CISA_KEV","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","ComputedHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-01-01","EffectiveAge":null,"EffectiveAgeDays":160,"Metrics":[],"Cvss":null,"Epss":null,"Kev":{"CveId":"CVE-2021-44228","DateAdded":"2026-01-01","Vendor":"Example","Product":"Widget","Ransomware":"Unknown","DatePath":"$.dateAdded","IdentityPath":"$.cveID","VendorPath":"$.vendorProject","ProductPath":"$.product","RansomwarePath":"$.knownRansomwareCampaignUse"},"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1","Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":null,"Denominator":1,"Score":null},
"EpssBaseline":{"Model":"epss-v1","Numerator":null,"Denominator":1,"Score":null},
"Weighted":{"Model":"weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Operational":{"Model":"kev-rule-v1","Numerator":null,"Denominator":0.75,"Score":null},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":null,"Denominator":1.00,"Score":null},
"Contributions":[{"Signal":"C","Availability":"missing","Value":null,"Weight":0.35,"EffectiveWeight":0.35,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null},
{"Signal":"E","Availability":"missing","Value":null,"Weight":0.40,"EffectiveWeight":0.4,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null},
{"Signal":"K","Availability":"valid","Value":1,"Weight":0.25,"EffectiveWeight":0.25,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":3,"RowId":null,"Path":"$.cveID"}],
"RoundingDifference":null},
"Tier":"urgent",
"Quality":{"Label":"review","ContinuousCoverage":0,"PresentProviders":["CISA_KEV"],"IntegrityIssues":[],"TemporalEligible":[3],"FreshnessFlags":[],"Conflicts":[],
"Limitations":[],"Flags":[{"Code":"IncompleteCoverageWithVerifiedKev","SourceRecordId":null,"Detail":null}]},
"Contributions":[{"Signal":"C","Availability":"missing","Value":null,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null},
{"Signal":"E","Availability":"missing","Value":null,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null}],
"RoundingDifference":null,
"PriorityRule":{"Code":"VerifiedKevPriorityOverride","SourceRecordId":3,"Detail":null},
"Reasons":[{"Code":"EvidenceReviewRequired","SourceRecordId":null,"Detail":null},
{"Code":"IncompleteCoverageWithVerifiedKev","SourceRecordId":null,"Detail":null},
{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
{"Code":"MissingEligibleCvss","SourceRecordId":null,"Detail":null},
{"Code":"MissingEligibleEpss","SourceRecordId":null,"Detail":null},
{"Code":"VerifiedKevPriorityOverride","SourceRecordId":3,"Detail":null}],
"PriorityScore":null}
```

</details>

<details>
<summary>6. Valid zeros — operational 0.00, experimental 0.00, standard, supported</summary>

```json
{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":0,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0,"Epss":{"Score":0,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0,"ListedByCutoff":null,"ListingDate":null,"ContinuousCoverage":2,
"Providers":[{"Code":"CISA_KEV","RecordCount":0,"State":"unknown","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"10C3F36D4B32E1945A50F920329DE1F99D48AF5BEBBF86673BC8B5FA57D4873D","ComputedHash":"10C3F36D4B32E1945A50F920329DE1F99D48AF5BEBBF86673BC8B5FA57D4873D","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":0,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":0,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"83647C6EB32D506F39AF7C229E7D825F94C99D7BBB345151F6A416FFE089B095","ComputedHash":"83647C6EB32D506F39AF7C229E7D825F94C99D7BBB345151F6A416FFE089B095","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,"Metrics":[],"Cvss":null,"Epss":{"Score":0,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1","Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":0,"Denominator":1,"Score":0},
"EpssBaseline":{"Model":"epss-v1","Numerator":0,"Denominator":1,"Score":0},
"Weighted":{"Model":"weighted-v1","Numerator":0.00,"Denominator":0.75,"Score":0},
"Operational":{"Model":"kev-rule-v1","Numerator":0.00,"Denominator":0.75,"Score":0},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":0.00,"Denominator":0.75,"Score":0},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":0.00,"Points":0,"DisplayPoints":0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":0.00,"Points":0,"DisplayPoints":0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],
"RoundingDifference":0},
"Tier":"standard",
"Quality":{"Label":"supported","ContinuousCoverage":2,"PresentProviders":["EPSS","NVD"],"IntegrityIssues":[],"TemporalEligible":[1,2],"FreshnessFlags":[],"Conflicts":[],
"Limitations":[],"Flags":[]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":0.00,"Points":0,"DisplayPoints":0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":0.00,"Points":0,"DisplayPoints":0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],
"RoundingDifference":0,
"PriorityRule":{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"BothContinuousSignalsEligible","SourceRecordId":null,"Detail":null},
{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
{"Code":"UnknownLocalKevStatus","SourceRecordId":null,"Detail":null},
{"Code":"WeightedScoreCalculated","SourceRecordId":null,"Detail":null}],
"PriorityScore":0}
```

</details>

<details>
<summary>7. Disputed EPSS — operational null, experimental null, insufficient, insufficient</summary>

```json
{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0.9,"Epss":{"Score":0.1,"Percentile":0.85,"RowId":24,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":null,"ListedByCutoff":null,"ListingDate":null,"ContinuousCoverage":1,
"Providers":[{"Code":"CISA_KEV","RecordCount":0,"State":"unknown","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"EPSS","RecordCount":2,"State":"conflicting","Eligible":false,"RepresentativeId":4,
"Reasons":["SimultaneousEpssConflict"]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,"Metrics":[],"Cvss":null,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"conflicting","Disposition":"disputed",
"Reasons":["SimultaneousEpssConflict"]},
{"RecordId":4,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"E6225C630EF23BCF61237B49741516A1C9C2DC13C0B1FA623F47EAE1F1127F13","ComputedHash":"E6225C630EF23BCF61237B49741516A1C9C2DC13C0B1FA623F47EAE1F1127F13","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,"Metrics":[],"Cvss":null,"Epss":{"Score":0.1,"Percentile":0.85,"RowId":24,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"conflicting","Disposition":"disputed",
"Reasons":["SimultaneousEpssConflict"]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1","Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":null,"Denominator":1,"Score":null},
"Weighted":{"Model":"weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Operational":{"Model":"kev-rule-v1","Numerator":null,"Denominator":0.75,"Score":null},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"conflicting","Value":null,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":4,"RowId":24,"Path":"$.epss"}],
"RoundingDifference":null},
"Tier":"insufficient",
"Quality":{"Label":"insufficient","ContinuousCoverage":1,"PresentProviders":["EPSS","NVD"],"IntegrityIssues":[],"TemporalEligible":[1,2,4],"FreshnessFlags":[],"Conflicts":[2,4],
"Limitations":[],"Flags":[{"Code":"MaterialEvidenceConflict","SourceRecordId":2,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":2,"Detail":"SimultaneousEpssConflict"},
{"Code":"MaterialEvidenceConflict","SourceRecordId":4,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":4,"Detail":"SimultaneousEpssConflict"}]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"conflicting","Value":null,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":4,"RowId":24,"Path":"$.epss"}],
"RoundingDifference":null,
"PriorityRule":{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":2,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":2,"Detail":"SimultaneousEpssConflict"},
{"Code":"MaterialEvidenceConflict","SourceRecordId":4,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":4,"Detail":"SimultaneousEpssConflict"},
{"Code":"MissingEligibleEpss","SourceRecordId":null,"Detail":null},
{"Code":"UnknownLocalKevStatus","SourceRecordId":null,"Detail":null}],
"PriorityScore":null}
```

</details>

<details>
<summary>8. Disputed listing date — operational 74.00, experimental 80.50, urgent, review</summary>

```json
{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0.9,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.6,"ListedByCutoff":true,"ListingDate":null,"ContinuousCoverage":2,
"Providers":[{"Code":"CISA_KEV","RecordCount":2,"State":"conflicting","Eligible":true,"RepresentativeId":4,
"Reasons":["ListingDateConflict"]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,"Metrics":[],"Cvss":null,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":3,"SourceId":3,"Code":"CISA_KEV","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","ComputedHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-01-01","EffectiveAge":null,"EffectiveAgeDays":160,"Metrics":[],"Cvss":null,"Epss":null,"Kev":{"CveId":"CVE-2021-44228","DateAdded":"2026-01-01","Vendor":"Example","Product":"Widget","Ransomware":"Unknown","DatePath":"$.dateAdded","IdentityPath":"$.cveID","VendorPath":"$.vendorProject","ProductPath":"$.product","RansomwarePath":"$.knownRansomwareCampaignUse"},"EpssMismatch":null,"Snapshot":null,"State":"conflicting","Disposition":"disputed",
"Reasons":["ListingDateConflict"]},
{"RecordId":4,"SourceId":3,"Code":"CISA_KEV","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"0B5577C86ADEC9A516FDCC13D3A43C0CF36D2E70C223F1196DCA7593203FE245","ComputedHash":"0B5577C86ADEC9A516FDCC13D3A43C0CF36D2E70C223F1196DCA7593203FE245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-02-01","EffectiveAge":null,"EffectiveAgeDays":129,"Metrics":[],"Cvss":null,"Epss":null,"Kev":{"CveId":"CVE-2021-44228","DateAdded":"2026-02-01","Vendor":"Example","Product":"Widget","Ransomware":"Unknown","DatePath":"$.dateAdded","IdentityPath":"$.cveID","VendorPath":"$.vendorProject","ProductPath":"$.product","RansomwarePath":"$.knownRansomwareCampaignUse"},"EpssMismatch":null,"Snapshot":null,"State":"conflicting","Disposition":"disputed",
"Reasons":["ListingDateConflict"]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1","Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":60.0,"Denominator":1,"Score":60.0},
"Weighted":{"Model":"weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Operational":{"Model":"kev-rule-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":80.500,"Denominator":1.00,"Score":80.5},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.35,"Numerator":31.500,"Points":31.5,"DisplayPoints":31.5,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.4,"Numerator":24.000,"Points":24.0,"DisplayPoints":24.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"},
{"Signal":"K","Availability":"conflicting","Value":1,"Weight":0.25,"EffectiveWeight":0.25,"Numerator":25.00,"Points":25,"DisplayPoints":25,"SourceRecordId":4,"RowId":null,"Path":"$.cveID"}],
"RoundingDifference":0.0},
"Tier":"urgent",
"Quality":{"Label":"review","ContinuousCoverage":2,"PresentProviders":["CISA_KEV","EPSS","NVD"],"IntegrityIssues":[],"TemporalEligible":[1,2,3,4],"FreshnessFlags":[],"Conflicts":[3,4],
"Limitations":[],"Flags":[{"Code":"MaterialEvidenceConflict","SourceRecordId":3,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":3,"Detail":"ListingDateConflict"},
{"Code":"MaterialEvidenceConflict","SourceRecordId":4,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":4,"Detail":"ListingDateConflict"}]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],
"RoundingDifference":0.0,
"PriorityRule":{"Code":"VerifiedKevPriorityOverride","SourceRecordId":4,"Detail":null},
"Reasons":[{"Code":"BothContinuousSignalsEligible","SourceRecordId":null,"Detail":null},
{"Code":"EvidenceReviewRequired","SourceRecordId":null,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":3,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":3,"Detail":"ListingDateConflict"},
{"Code":"MaterialEvidenceConflict","SourceRecordId":4,"Detail":null},
{"Code":"MaterialEvidenceConflict","SourceRecordId":4,"Detail":"ListingDateConflict"},
{"Code":"VerifiedKevPriorityOverride","SourceRecordId":4,"Detail":null},
{"Code":"WeightedScoreCalculated","SourceRecordId":null,"Detail":null}],
"PriorityScore":74.0}
```

</details>

<details>
<summary>9. Reconstruction — operational 74.00, experimental 74.00, standard, review</summary>

```json
{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"reconstruction"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":null,"Reason":null,"Mismatch":null},"C":0.9,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":null,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.6,"ListedByCutoff":null,"ListingDate":null,"ContinuousCoverage":2,
"Providers":[{"Code":"CISA_KEV","RecordCount":0,"State":"unknown","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":null,"Reason":null,"Mismatch":null}],"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":null,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,"Metrics":[],"Cvss":null,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":null,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":["ApproximateRetrieval","HistoricalVisibilityUnknown","MutableStateIgnored"]},
"Policy":{"PolicyVersion":"threatfusion-pilot-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":true,"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1","Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":60.0,"Denominator":1,"Score":60.0},
"Weighted":{"Model":"weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Operational":{"Model":"kev-rule-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":null,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":null,"Path":"$.epss"}],
"RoundingDifference":0.0},
"Tier":"standard",
"Quality":{"Label":"review","ContinuousCoverage":2,"PresentProviders":["EPSS","NVD"],"IntegrityIssues":[],"TemporalEligible":[1,2],"FreshnessFlags":[],"Conflicts":[],
"Limitations":["ApproximateRetrieval","HistoricalVisibilityUnknown","MutableStateIgnored"],"Flags":[{"Code":"ApproximateReconstruction","SourceRecordId":null,"Detail":null},
{"Code":"PreparationLimitation","SourceRecordId":null,"Detail":"ApproximateRetrieval"},
{"Code":"PreparationLimitation","SourceRecordId":null,"Detail":"HistoricalVisibilityUnknown"},
{"Code":"PreparationLimitation","SourceRecordId":null,"Detail":"MutableStateIgnored"}]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":null,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":null,"Path":"$.epss"}],
"RoundingDifference":0.0,
"PriorityRule":{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"ApproximateReconstruction","SourceRecordId":null,"Detail":null},
{"Code":"BothContinuousSignalsEligible","SourceRecordId":null,"Detail":null},
{"Code":"EvidenceReviewRequired","SourceRecordId":null,"Detail":null},
{"Code":"PreparationLimitation","SourceRecordId":null,"Detail":"ApproximateRetrieval"},
{"Code":"PreparationLimitation","SourceRecordId":null,"Detail":"HistoricalVisibilityUnknown"},
{"Code":"PreparationLimitation","SourceRecordId":null,"Detail":"MutableStateIgnored"},
{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
{"Code":"UnknownLocalKevStatus","SourceRecordId":null,"Detail":null},
{"Code":"WeightedScoreCalculated","SourceRecordId":null,"Detail":null}],
"PriorityScore":74.0}
```

</details>

<details>
<summary>10. Equal weights — operational 75.00, experimental 74.00, standard, supported</summary>

```json
{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0.9,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.6,"ListedByCutoff":null,"ListingDate":null,"ContinuousCoverage":2,
"Providers":[{"Code":"CISA_KEV","RecordCount":0,"State":"unknown","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,"Metrics":[],"Cvss":null,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"equal-v1","CvssWeight":0.5,"EpssWeight":0.5,"KevOverride":true,"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1","Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":60.0,"Denominator":1,"Score":60.0},
"Weighted":{"Model":"weighted-v1","Numerator":75.00,"Denominator":1.0,"Score":75.0},
"Operational":{"Model":"kev-rule-v1","Numerator":75.00,"Denominator":1.0,"Score":75.0},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],
"RoundingDifference":0.0},
"Tier":"standard",
"Quality":{"Label":"supported","ContinuousCoverage":2,"PresentProviders":["EPSS","NVD"],"IntegrityIssues":[],"TemporalEligible":[1,2],"FreshnessFlags":[],"Conflicts":[],
"Limitations":[],"Flags":[]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.5,"EffectiveWeight":0.5,"Numerator":45.00,"Points":45.0,"DisplayPoints":45.0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.5,"EffectiveWeight":0.5,"Numerator":30.00,"Points":30.0,"DisplayPoints":30.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],
"RoundingDifference":0.0,
"PriorityRule":{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"BothContinuousSignalsEligible","SourceRecordId":null,"Detail":null},
{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
{"Code":"UnknownLocalKevStatus","SourceRecordId":null,"Detail":null},
{"Code":"WeightedScoreCalculated","SourceRecordId":null,"Detail":null}],
"PriorityScore":75.0}
```

</details>

<details>
<summary>11. Disabled override, KEV only — operational null, experimental null, insufficient, review</summary>

```json
{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"Cvss":null,"C":null,"Epss":null,"ScoreDate":null,"E":null,"ListedByCutoff":true,"ListingDate":"2026-01-01","ContinuousCoverage":0,
"Providers":[{"Code":"CISA_KEV","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":3,
"Reasons":[]},
{"Code":"EPSS","RecordCount":0,"State":"missing","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"NVD","RecordCount":0,"State":"missing","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]}],
"Candidates":[{"RecordId":3,"SourceId":3,"Code":"CISA_KEV","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","ComputedHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-01-01","EffectiveAge":null,"EffectiveAgeDays":160,"Metrics":[],"Cvss":null,"Epss":null,"Kev":{"CveId":"CVE-2021-44228","DateAdded":"2026-01-01","Vendor":"Example","Product":"Widget","Ransomware":"Unknown","DatePath":"$.dateAdded","IdentityPath":"$.cveID","VendorPath":"$.vendorProject","ProductPath":"$.product","RansomwarePath":"$.knownRansomwareCampaignUse"},"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"continuous-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":false,"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1","Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":null,"Denominator":1,"Score":null},
"EpssBaseline":{"Model":"epss-v1","Numerator":null,"Denominator":1,"Score":null},
"Weighted":{"Model":"weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Operational":{"Model":"kev-rule-v1","Numerator":null,"Denominator":0.75,"Score":null},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":null,"Denominator":1.00,"Score":null},
"Contributions":[{"Signal":"C","Availability":"missing","Value":null,"Weight":0.35,"EffectiveWeight":0.35,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null},
{"Signal":"E","Availability":"missing","Value":null,"Weight":0.40,"EffectiveWeight":0.4,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null},
{"Signal":"K","Availability":"valid","Value":1,"Weight":0.25,"EffectiveWeight":0.25,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":3,"RowId":null,"Path":"$.cveID"}],
"RoundingDifference":null},
"Tier":"insufficient",
"Quality":{"Label":"review","ContinuousCoverage":0,"PresentProviders":["CISA_KEV"],"IntegrityIssues":[],"TemporalEligible":[3],"FreshnessFlags":[],"Conflicts":[],
"Limitations":[],"Flags":[{"Code":"IncompleteCoverageWithVerifiedKev","SourceRecordId":null,"Detail":null}]},
"Contributions":[{"Signal":"C","Availability":"missing","Value":null,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null},
{"Signal":"E","Availability":"missing","Value":null,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null}],
"RoundingDifference":null,
"PriorityRule":{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"EvidenceReviewRequired","SourceRecordId":null,"Detail":null},
{"Code":"IncompleteCoverageWithVerifiedKev","SourceRecordId":null,"Detail":null},
{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
{"Code":"KevOverrideDisabled","SourceRecordId":3,"Detail":null},
{"Code":"MissingEligibleCvss","SourceRecordId":null,"Detail":null},
{"Code":"MissingEligibleEpss","SourceRecordId":null,"Detail":null}],
"PriorityScore":null}
```

</details>

<details>
<summary>12. Disabled override, KEV and EPSS — operational null, experimental null, insufficient, review</summary>

```json
{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"Cvss":null,"C":null,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.6,"ListedByCutoff":true,"ListingDate":"2026-01-01","ContinuousCoverage":1,
"Providers":[{"Code":"CISA_KEV","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":3,
"Reasons":[]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":0,"State":"missing","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]}],
"Candidates":[{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,"Metrics":[],"Cvss":null,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":3,"SourceId":3,"Code":"CISA_KEV","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","ComputedHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-01-01","EffectiveAge":null,"EffectiveAgeDays":160,"Metrics":[],"Cvss":null,"Epss":null,"Kev":{"CveId":"CVE-2021-44228","DateAdded":"2026-01-01","Vendor":"Example","Product":"Widget","Ransomware":"Unknown","DatePath":"$.dateAdded","IdentityPath":"$.cveID","VendorPath":"$.vendorProject","ProductPath":"$.product","RansomwarePath":"$.knownRansomwareCampaignUse"},"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"continuous-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":false,"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1","Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":null,"Denominator":1,"Score":null},
"EpssBaseline":{"Model":"epss-v1","Numerator":60.0,"Denominator":1,"Score":60.0},
"Weighted":{"Model":"weighted-v1","Numerator":null,"Denominator":0.75,"Score":null},
"Operational":{"Model":"kev-rule-v1","Numerator":null,"Denominator":0.75,"Score":null},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":null,"Denominator":1.00,"Score":null},
"Contributions":[{"Signal":"C","Availability":"missing","Value":null,"Weight":0.35,"EffectiveWeight":0.35,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.4,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":2,"RowId":22,"Path":"$.epss"},
{"Signal":"K","Availability":"valid","Value":1,"Weight":0.25,"EffectiveWeight":0.25,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":3,"RowId":null,"Path":"$.cveID"}],
"RoundingDifference":null},
"Tier":"insufficient",
"Quality":{"Label":"review","ContinuousCoverage":1,"PresentProviders":["CISA_KEV","EPSS"],"IntegrityIssues":[],"TemporalEligible":[2,3],"FreshnessFlags":[],"Conflicts":[],
"Limitations":[],"Flags":[{"Code":"IncompleteCoverageWithVerifiedKev","SourceRecordId":null,"Detail":null}]},
"Contributions":[{"Signal":"C","Availability":"missing","Value":null,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":null,"RowId":null,"Path":null},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":null,"Points":null,"DisplayPoints":null,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],
"RoundingDifference":null,
"PriorityRule":{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"EvidenceReviewRequired","SourceRecordId":null,"Detail":null},
{"Code":"IncompleteCoverageWithVerifiedKev","SourceRecordId":null,"Detail":null},
{"Code":"InsufficientContinuousCoverage","SourceRecordId":null,"Detail":null},
{"Code":"KevOverrideDisabled","SourceRecordId":3,"Detail":null},
{"Code":"MissingEligibleCvss","SourceRecordId":null,"Detail":null}],
"PriorityScore":null}
```

</details>

<details>
<summary>13. Disabled override, verified KEV comparison — operational 74.00, experimental 80.50, standard, supported</summary>

```json
{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0.9,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.6,"ListedByCutoff":true,"ListingDate":"2026-01-01","ContinuousCoverage":2,
"Providers":[{"Code":"CISA_KEV","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":3,
"Reasons":[]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,"Metrics":[],"Cvss":null,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":3,"SourceId":3,"Code":"CISA_KEV","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","ComputedHash":"47C318F9C14E81276CE28C9FA571BB1AF445EDCA0467879ED26E1A9D0137373D","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"raw-v1","Parsed":true,"TemporalEligible":true,"Normalized":null,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-01-01","EffectiveAge":null,"EffectiveAgeDays":160,"Metrics":[],"Cvss":null,"Epss":null,"Kev":{"CveId":"CVE-2021-44228","DateAdded":"2026-01-01","Vendor":"Example","Product":"Widget","Ransomware":"Unknown","DatePath":"$.dateAdded","IdentityPath":"$.cveID","VendorPath":"$.vendorProject","ProductPath":"$.product","RansomwarePath":"$.knownRansomwareCampaignUse"},"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"continuous-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":false,"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1","Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":60.0,"Denominator":1,"Score":60.0},
"Weighted":{"Model":"weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Operational":{"Model":"kev-rule-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":80.500,"Denominator":1.00,"Score":80.5},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.35,"Numerator":31.500,"Points":31.5,"DisplayPoints":31.5,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.4,"Numerator":24.000,"Points":24.0,"DisplayPoints":24.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"},
{"Signal":"K","Availability":"valid","Value":1,"Weight":0.25,"EffectiveWeight":0.25,"Numerator":25.00,"Points":25,"DisplayPoints":25,"SourceRecordId":3,"RowId":null,"Path":"$.cveID"}],
"RoundingDifference":0.0},
"Tier":"standard",
"Quality":{"Label":"supported","ContinuousCoverage":2,"PresentProviders":["CISA_KEV","EPSS","NVD"],"IntegrityIssues":[],"TemporalEligible":[1,2,3],"FreshnessFlags":[],"Conflicts":[],
"Limitations":[],"Flags":[]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],
"RoundingDifference":0.0,
"PriorityRule":{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"BothContinuousSignalsEligible","SourceRecordId":null,"Detail":null},
{"Code":"KevOverrideDisabled","SourceRecordId":3,"Detail":null},
{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
{"Code":"WeightedScoreCalculated","SourceRecordId":null,"Detail":null}],
"PriorityScore":74.0}
```

</details>

<details>
<summary>14. Disabled override, unknown KEV comparison — operational 74.00, experimental 74.00, standard, supported</summary>

```json
{"Features":{"Request":{"CveId":"CVE-2021-44228","Cutoff":"2026-06-10T12:00:00+00:00","Mode":"observed"},
"Policy":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"C":0.9,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"ScoreDate":"2026-06-09","E":0.6,"ListedByCutoff":null,"ListingDate":null,"ContinuousCoverage":2,
"Providers":[{"Code":"CISA_KEV","RecordCount":0,"State":"unknown","Eligible":false,"RepresentativeId":null,
"Reasons":["NoLocalEvidence"]},
{"Code":"EPSS","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":2,
"Reasons":[]},
{"Code":"NVD","RecordCount":1,"State":"valid","Eligible":true,"RepresentativeId":1,
"Reasons":[]}],
"Candidates":[{"RecordId":1,"SourceId":1,"Code":"NVD","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","ComputedHash":"948E5017BA0E3DBF5B631C7AA7DB1966ABDE4D82F5104014093F1CCE433631DF","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":"2025-01-01T00:00:00+00:00","EffectiveAtUtc":"2026-06-05T00:00:00+00:00","EffectiveDate":null,"EffectiveAge":"5.12:00:00","EffectiveAgeDays":null,"Metrics":[{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null}],"Cvss":{"Raw":{"Path":"$.metrics.cvssMetricV31[0]","Version":"3.1","Type":"Primary","Contributor":"alpha","BaseScore":9,"Severity":"HIGH","Vector":"synthetic"},"RowId":10,"Reason":null,"Mismatch":null},"Epss":null,"Kev":null,"EpssMismatch":null,"Snapshot":{"RecordId":1,"Id":12,"Modified":"2026-06-05T00:00:00+00:00"},"State":"valid","Disposition":"selected",
"Reasons":[]},
{"RecordId":2,"SourceId":2,"Code":"EPSS","ExternalId":"CVE-2021-44228","RetrievedAtUtc":"2026-06-10T12:00:00+00:00","PayloadHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","ComputedHash":"4BBACA0535452790EE4012792DF9576A99D1C4FF2A28C1C215811E568D5F9245","Integrity":"valid","RetrievalAge":"00:00:00","Extractor":"paired-v1","Parsed":true,"TemporalEligible":true,"Normalized":true,"Published":null,"EffectiveAtUtc":null,"EffectiveDate":"2026-06-09","EffectiveAge":null,"EffectiveAgeDays":1,"Metrics":[],"Cvss":null,"Epss":{"Score":0.6,"Percentile":0.85,"RowId":22,"ScorePath":"$.epss","PercentilePath":"$.percentile","DatePath":"$.date"},"Kev":null,"EpssMismatch":null,"Snapshot":null,"State":"valid","Disposition":"selected",
"Reasons":[]}],
"Limitations":[]},
"Policy":{"PolicyVersion":"continuous-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevOverride":false,"Freshness":{"EpssDays":7,"NvdReviewDays":90,"KevReviewDays":90},"EngineVersion":"fusion-1","SchemaVersion":1,"CvssModel":"cvss-v1","EpssModel":"epss-v1","WeightedModel":"weighted-v1","OperationalModel":"kev-rule-v1","QualityRules":"evidence-coverage-v1","Comparison":{"Model":"experimental-kev-weighted-v1","CvssWeight":0.35,"EpssWeight":0.40,"KevWeight":0.25},"RequiredCoverage":2,"Scale":2,"Rounding":"toEven","Experimental":true},
"CvssBaseline":{"Model":"cvss-v1","Numerator":90.0,"Denominator":1,"Score":90.0},
"EpssBaseline":{"Model":"epss-v1","Numerator":60.0,"Denominator":1,"Score":60.0},
"Weighted":{"Model":"weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Operational":{"Model":"kev-rule-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"ExperimentalKevWeighted":{"Result":{"Model":"experimental-kev-weighted-v1","Numerator":55.500,"Denominator":0.75,"Score":74.0},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],
"RoundingDifference":0.0},
"Tier":"standard",
"Quality":{"Label":"supported","ContinuousCoverage":2,"PresentProviders":["EPSS","NVD"],"IntegrityIssues":[],"TemporalEligible":[1,2],"FreshnessFlags":[],"Conflicts":[],
"Limitations":[],"Flags":[]},
"Contributions":[{"Signal":"C","Availability":"valid","Value":0.9,"Weight":0.35,"EffectiveWeight":0.4666666666666666666666666667,"Numerator":31.500,"Points":42.0,"DisplayPoints":42.0,"SourceRecordId":1,"RowId":10,"Path":"$.metrics.cvssMetricV31[0]"},
{"Signal":"E","Availability":"valid","Value":0.6,"Weight":0.40,"EffectiveWeight":0.5333333333333333333333333333,"Numerator":24.000,"Points":32.0,"DisplayPoints":32.0,"SourceRecordId":2,"RowId":22,"Path":"$.epss"}],
"RoundingDifference":0.0,
"PriorityRule":{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
"Reasons":[{"Code":"BothContinuousSignalsEligible","SourceRecordId":null,"Detail":null},
{"Code":"StandardQueue","SourceRecordId":null,"Detail":null},
{"Code":"UnknownLocalKevStatus","SourceRecordId":null,"Detail":null},
{"Code":"WeightedScoreCalculated","SourceRecordId":null,"Detail":null}],
"PriorityScore":74.0}
```

</details>

## 19. Complete test inventory

FusionScoringTests uses FusionPreparationTests builders and FusionPreparer. Each fact exercises multiple assertions.

| Test | Cases | Checks |
|---|---:|---|
| Mathematics | 5 | Endpoints, baselines, pilot 74, repeating divisions, provenance, quality |
| MidpointAndResidual | 1 | Half-even ties and negative display residual |
| GridProperties | 1 | 121 input pairs, bounds, monotonicity on both axes, weight scaling and equal weights |
| Decisions | 8 | Every provider combination under both KEV settings, null contributions and tiers |
| BlockedRepresentatives | 1 | Stale EPSS and disputed raw values cannot leak |
| ListingAndReview | 1 | Disputed dates, invalid hash, future listing, old retrievals and ordinary alternatives |
| HistoricalAndUnknownReasons | 1 | Reconstruction, later retrieval exclusion and unknown reason handling |
| InvalidPolicies | 1 | Bounds, version consistency, identifiers, rounding, rules and decimal scale |
| InvalidContracts | 1 | Coverage, range, provenance, eligibility, freshness, listing and cancellation |
| Determinism | 1 | Repeated serialization, fa-IR, candidate permutation, reason and contribution ordering, unchanged input |

Additional final-review cases

| Test | Cases | Checks |
|---|---:|---|
| ExperimentalComparison | 1 | Verified and unknown denominators, contributions, provenance, null versus zero, midpoint, residual, catalog and equal policy independence |
| ListingTrustAndDisputes | 1 | Invalid and future exclusions, disputed positive and invariant review flags |
| ExactQueueOrdering | 1 | Display ties, equivalent ratios, scored and unscored queue order |
| OrdinalTieBreaks | 1 | Scored and unscored canonical CVE ordering |

Decisions now compares the complete quality vector and experimental result across both switch settings for all eight combinations, including abstentions.

## 20. Build and regression results

Explicit Release builds of ThreatusionProj.csproj and tests/ThreatusionProj.Tests/ThreatusionProj.Tests.csproj each succeeded with zero warnings and errors. Both used --no-restore -p:DebugType=None -p:UseAppHost=false. The full Release suite used the newly compiled assembly with --no-build --no-restore and the isolated PostgreSQL opt-in disabled. The temporary example exporter was removed before the final build.

| Total | Passed | Failed | Skipped | New permanent tests |
|---:|---:|---:|---:|---:|
| 232 | 230 | 0 | 2 | 25 |

Four additional cases since the 228-test review. All 14 JSON examples and the pilot snapshot were checked against regenerated fixture output.

Existing local Swagger assertions passed at 28 operations. The snapshot comparison passed with zero pending relational differences. The skipped PostgresNormalizationTests were FailureAfterSaveRollsBackSnapshot and ConcurrentCommitsAndReplay. No live database verification was performed.

## 21. Scientific limitations

CVSS severity and EPSS exploitation probability measure different concepts. Range scaling cannot harmonize CVSS versions. The experimental weights require empirical ranking evaluation. Composite points are neither calibrated probabilities nor validated predictions of attacks or financial loss. Asset exposure and business impact are outside this model. Historical listing does not prove current membership. Local silence is unknown. Only the experimental comparison assigns numerical KEV weight. Quality is qualitative and carries no statistical confidence interpretation. Strict two-signal eligibility may reduce coverage. Reconstruction approximates historical knowledge. Future evaluation needs temporal holdout, availability-aware cutoffs and independent outcomes to avoid leakage and circular use of KEV as its own label.

## 22. Remaining technical debt

The reported 22 deployed tables and four migrations are user-supplied. Actual isolation, rollback, concurrency and append-only enforcement remain unverified. Archive policies, quality reason mappings, engines and extractors before promising deterministic replay. The catalog is deliberately closed. Adding a policy requires a reviewed definition and tests. The validator verifies internal references and trusts the preparation boundary for actual source authenticity.

## 23. Readiness for Phase 5E

The immutable result provides model arithmetic, evidence references, priority rule, material flags and candidate dispositions for future explanation work. The corrected precedence, comparator and queue are ready for final review. Phase 5E requires explicit approval. Full adjudication, prose explanations and persistence remain outside this phase.

## 24. Scope compliance

Only scoring, policy, evidence quality, tests and documentation changed. No changes to Phase 5C selection, ingestion, normalization, EF mappings, migrations, snapshot, APIs, packages or Rider files. No live providers, database access, persisted assessments, orchestration, idempotency, final hashes, application shutdown, commit or push. Phase 5E awaits explicit approval.

### Final correction record

Final Phase 5D review correction. This supersedes the earlier amendment tying quality to an enabled override. With fewer than two eligible continuous inputs, a verified historical KEV positive always gives review quality. Without that positive, quality is insufficient. Complete coverage gives supported unless material limitations require review. Preserve flags in every case. The switch changes priority only. A disabled override with incomplete coverage and a verified listing therefore yields insufficient tier, null score and review quality. Midpoint-to-even remains binding.

KEV changes no operational points. Section 5B's separate experimental comparison uses weights 0.35, 0.40 and 0.25, requires eligible C and E and includes K only for verified positives. Unknown status omits K from both sums. Negative membership remains unsupported. Operational ranking uses descending exact ratios within tiers and ordinal CVE ties.
