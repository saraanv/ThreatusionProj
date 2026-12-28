namespace ThreatusionProj.Application.DTOs.Normalized;

public class OverviewDto
{
    public string CveId { get; set; } = null!;
    public List<string> AvailableSources { get; set; } = [];
    public List<SourceCoverageDto> Sources { get; set; } = [];
    public bool HasNormalizedRows { get; set; }
    public int TotalEvidenceCount { get; set; }
    public int SelectedEvidenceCount { get; set; }
    public DateTimeOffset? LatestRetrievedAtUtc { get; set; }
    public int SelectedWithRows { get; set; }
    public int SelectedWithoutRows { get; set; }
    public NormalizedCountsDto Counts { get; set; } = null!;
}
