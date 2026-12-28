using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.Normalization;

public sealed class NormalizationResultDto
{
    internal bool InvalidEvidence { get; set; }
    public long SourceRecordId { get; init; }
    public string SourceCode { get; init; } = string.Empty;
    public string ExternalRecordId { get; init; } = string.Empty;
    public NormalizationStatus Status { get; internal set; }
    public bool AlreadyNormalized => Status == NormalizationStatus.AlreadyNormalized;
    public IReadOnlyDictionary<string, int> Extracted { get; internal set; } = new Dictionary<string, int>();
    public IReadOnlyDictionary<string, int> Persisted { get; internal set; } = new Dictionary<string, int>();
    public IReadOnlyList<string> Warnings { get; internal set; } = [];
    public string? Error { get; internal set; }
}
