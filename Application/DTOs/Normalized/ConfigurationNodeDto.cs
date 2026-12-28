namespace ThreatusionProj.Application.DTOs.Normalized;

public class ConfigurationNodeDto
{
    public long Id { get; set; }
    public string EvidencePath { get; set; } = null!;
    public long? ParentNodeId { get; set; }
    public string? Operator { get; set; }
    public bool? Negate { get; set; }
    public List<CpeMatchDto> Matches { get; set; } = [];
    public List<ConfigurationNodeDto> Children { get; set; } = [];
}
