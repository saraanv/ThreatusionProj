namespace ThreatusionProj.Application.DTOs.Normalized;

public class SourceCoverageDto
{
    public string SourceCode { get; set; } = null!;
    public string SourceName { get; set; } = null!;
    public int TotalEvidenceCount { get; set; }
    public int SelectedEvidenceCount { get; set; }
    public DateTimeOffset? LatestRetrievedAtUtc { get; set; }
    public int SelectedWithRows { get; set; }
    public int SelectedWithoutRows { get; set; }
    public NormalizedCountsDto Counts { get; set; } = null!;
}
