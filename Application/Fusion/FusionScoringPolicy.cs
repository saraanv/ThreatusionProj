using System.Collections.Immutable;

namespace ThreatusionProj.Application.Fusion;

public sealed record FusionScoringPolicy(string PolicyVersion, decimal CvssWeight, decimal EpssWeight,
    bool KevOverride, FreshnessPolicy Freshness)
{
    public string EngineVersion { get; init; } = "fusion-1";
    public int SchemaVersion { get; init; } = 1;
    public string CvssModel { get; init; } = "cvss-v1";
    public string EpssModel { get; init; } = "epss-v1";
    public string WeightedModel { get; init; } = "weighted-v1";
    public string OperationalModel { get; init; } = "kev-rule-v1";
    public string QualityRules { get; init; } = "evidence-coverage-v1";
    public KevComparisonPolicy Comparison { get; init; } = new("experimental-kev-weighted-v1", 0.35m, 0.40m, 0.25m);
    public int RequiredCoverage { get; init; } = 2;
    public int Scale { get; init; } = 2;
    public MidpointRounding Rounding { get; init; } = MidpointRounding.ToEven;
    public bool Experimental { get; init; } = true;
}

public static class FusionPolicyCatalog
{
    public static FusionScoringPolicy Pilot { get; } = new("threatfusion-pilot-v1", 0.35m, 0.40m, true, new());
    public static FusionScoringPolicy Equal { get; } = new("equal-v1", 0.5m, 0.5m, true, new());
    public static FusionScoringPolicy Scaled { get; } = new("scaled-v1", 35m, 40m, true, new());
    public static FusionScoringPolicy WithoutOverride { get; } = new("continuous-v1", 0.35m, 0.40m, false, new());

    public static FusionScoringPolicy Validate(FusionScoringPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (!ValidWeight(policy.CvssWeight) || !ValidWeight(policy.EpssWeight) ||
            policy.Freshness is not { EpssDays: >= 0 and <= 3650, NvdReviewDays: >= 0 and <= 3650,
                KevReviewDays: >= 0 and <= 3650 })
            throw new ArgumentException("Policy outside supported bounds.");
        // Return the registered instance so even equivalent decimal scales serialize consistently.
        foreach (var known in new[] { Pilot, Equal, Scaled, WithoutOverride })
            if (known == policy) return known;
        throw new ArgumentException("Unregistered or altered fusion policy.");
    }

    private static bool ValidWeight(decimal value)
    {
        return value is > 0 and <= 100 && decimal.Round(value, 6) == value;
    }
}

public sealed record KevComparisonPolicy(string Model, decimal CvssWeight, decimal EpssWeight, decimal KevWeight);
public sealed record KevComparison(ModelScore Result, ImmutableArray<SignalContribution> Contributions,
    decimal? RoundingDifference);

public enum PriorityTier { Urgent, Standard, Insufficient }
public enum QualityLabel { Supported, Review, Insufficient }

public sealed record ModelScore(string Model, decimal? Numerator, decimal Denominator, decimal? Score);
public sealed record SignalContribution(string Signal, Availability Availability, decimal? Value,
    decimal Weight, decimal EffectiveWeight, decimal? Numerator, decimal? Points, decimal? DisplayPoints,
    long? SourceRecordId, long? RowId, string? Path);
public sealed record ScoringReason(string Code, long? SourceRecordId = null, string? Detail = null);
public sealed record EvidenceQuality(QualityLabel Label, int ContinuousCoverage,
    ImmutableArray<string> PresentProviders, ImmutableArray<long> IntegrityIssues,
    ImmutableArray<long> TemporalEligible, ImmutableArray<long> FreshnessFlags,
    ImmutableArray<long> Conflicts, ImmutableArray<string> Limitations,
    ImmutableArray<ScoringReason> Flags);
public sealed record FusionScoringResult(PreparedFeatures Features, FusionScoringPolicy Policy,
    ModelScore CvssBaseline, ModelScore EpssBaseline, ModelScore Weighted, ModelScore Operational,
    KevComparison ExperimentalKevWeighted,
    PriorityTier Tier, EvidenceQuality Quality, ImmutableArray<SignalContribution> Contributions,
    decimal? RoundingDifference, ScoringReason PriorityRule, ImmutableArray<ScoringReason> Reasons)
{
    public decimal? PriorityScore => Operational.Score;
}
