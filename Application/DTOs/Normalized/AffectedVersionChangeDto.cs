namespace ThreatusionProj.Application.DTOs.Normalized;

public class AffectedVersionChangeDto
{
    public long Id { get; set; }
    public string EvidencePath { get; set; } = null!;
    public string? AtVersion { get; set; }
    public string? Status { get; set; }
}
