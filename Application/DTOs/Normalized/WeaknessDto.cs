namespace ThreatusionProj.Application.DTOs.Normalized;

public class WeaknessDto
{
    public long Id { get; set; }
    public string EvidencePath { get; set; } = null!;
    public string? Contributor { get; set; }
    public string? MetricType { get; set; }
    public string? Language { get; set; }
    public string OriginalValue { get; set; } = null!;
    public string? CweId { get; set; }
    public ProvenanceDto Evidence { get; set; } = null!;
}
