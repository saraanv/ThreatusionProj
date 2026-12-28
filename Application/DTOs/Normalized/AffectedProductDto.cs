namespace ThreatusionProj.Application.DTOs.Normalized;

public class AffectedProductDto
{
    public long Id { get; set; }
    public string EvidencePath { get; set; } = null!;
    public string? Contributor { get; set; }
    public string? Vendor { get; set; }
    public string? Product { get; set; }
    public string? PackageName { get; set; }
    public string? CollectionUrl { get; set; }
    public string? DefaultStatus { get; set; }
    public ProvenanceDto Evidence { get; set; } = null!;
    public List<AffectedVersionDto> Versions { get; set; } = [];
}
