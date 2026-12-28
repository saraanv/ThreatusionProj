namespace ThreatusionProj.Application.DTOs.Normalized;

public class DetailsDto
{
    public SnapshotDto Snapshot { get; set; } = null!;
    public List<CvssMetricDto> Cvss { get; set; } = [];
    public List<WeaknessDto> Weaknesses { get; set; } = [];
    public List<ReferenceDto> References { get; set; } = [];
    public List<AffectedProductDto> AffectedProducts { get; set; } = [];
    public List<ConfigurationDto> Configurations { get; set; } = [];
    public List<CveTagDto> Tags { get; set; } = [];
    public List<SsvcAssessmentDto> Ssvc { get; set; } = [];
}
