namespace ThreatusionProj.Entities;

public class FusionAssessment
{
    public long Id { get; init; }

    public string CveId { get; init; } = string.Empty;

    public DateTimeOffset AsOfUtc { get; init; }

    public DateTimeOffset GeneratedAtUtc { get; init; }

    public string Mode { get; init; } = string.Empty;

    public string PolicyVersion { get; init; } = string.Empty;

    public string EngineVersion { get; init; } = string.Empty;

    public string PolicyHash { get; init; } = string.Empty;

    public string Policy { get; init; } = string.Empty;

    public string Fingerprint { get; init; } = string.Empty;

    public string ResultHash { get; init; } = string.Empty;

    public string Tier { get; init; } = string.Empty;

    public decimal? Score { get; init; }

    public string Quality { get; init; } = string.Empty;

    public string Decision { get; init; } = string.Empty;

    public ICollection<FusionAssessmentEvidence> Evidence { get; } = new List<FusionAssessmentEvidence>();
}
