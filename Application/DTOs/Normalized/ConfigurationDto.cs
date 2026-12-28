namespace ThreatusionProj.Application.DTOs.Normalized;

public class ConfigurationDto
{
    public long Id { get; set; }
    public string EvidencePath { get; set; } = null!;
    public string? Operator { get; set; }
    public bool? Negate { get; set; }
    public ProvenanceDto Evidence { get; set; } = null!;
    public List<ConfigurationNodeDto> Nodes { get; set; } = [];
}
