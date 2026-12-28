namespace ThreatusionProj.Application.DTOs.Normalized;

public class AffectedVersionDto
{
    public long Id { get; set; }
    public string EvidencePath { get; set; } = null!;
    public string? Version { get; set; }
    public string? VersionType { get; set; }
    public string? LessThan { get; set; }
    public string? LessThanOrEqual { get; set; }
    public string? Status { get; set; }
    public List<AffectedVersionChangeDto> Changes { get; set; } = [];
}
