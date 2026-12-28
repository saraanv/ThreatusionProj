namespace ThreatusionProj.Application.DTOs.Normalized;

public class CveTagDto
{
    public long Id { get; set; }
    public string EvidencePath { get; set; } = null!;
    public string? Contributor { get; set; }
    public string Tag { get; set; } = null!;
    public ProvenanceDto Evidence { get; set; } = null!;
}
