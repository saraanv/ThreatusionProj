namespace ThreatusionProj.Entities;

public class FusionAssessmentEvidence
{
    public long AssessmentId { get; init; }

    public long SourceRecordId { get; init; }

    public string SourceCode { get; init; } = string.Empty;

    public string ExternalRecordId { get; init; } = string.Empty;

    public string? OriginalPayloadHash { get; init; }

    public string? ComputedPayloadHash { get; init; }

    public string IntegrityStatus { get; init; } = string.Empty;

    public DateTimeOffset RetrievedAtUtc { get; init; }

    public DateTimeOffset? EffectiveAtUtc { get; init; }

    public DateOnly? EffectiveDate { get; init; }

    public string Disposition { get; init; } = string.Empty;

    public string Observation { get; init; } = string.Empty;

    public FusionAssessment Assessment { get; init; } = null!;

    public SourceRecord SourceRecord { get; init; } = null!;
}
