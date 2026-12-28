namespace ThreatusionProj.Application.DTOs.Normalized;

public class ReferenceDto
{
    public long Id { get; set; }
    public string Url { get; set; } = null!;
    public string? Contributor { get; set; }
    public ProvenanceDto Evidence { get; set; } = null!;
    public List<ReferenceTagDto> Tags { get; set; } = [];
}
