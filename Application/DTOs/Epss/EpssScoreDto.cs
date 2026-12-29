using System.Text.Json.Serialization;
using ThreatusionProj.Application.DTOs.Normalized;

namespace ThreatusionProj.Application.DTOs.Epss;

public sealed class EpssScoreDto
{
    public long Id { get; init; }
    public string CveId { get; init; } = null!;
    public DateOnly ScoreDate { get; init; }
    public decimal EpssScore { get; init; }
    public decimal Percentile { get; init; }
    public int? VulnerabilityId { get; init; }
    public bool LinkedToNvdVulnerability => VulnerabilityId.HasValue;
    public ProvenanceDto Evidence { get; init; } = null!;
    public bool IsLatestObservation { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PayloadHash { get; init; }
}
