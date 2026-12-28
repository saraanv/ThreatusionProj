namespace ThreatusionProj.Application.DTOs.Normalized;

public class SnapshotDto
{
    public ProvenanceDto Evidence { get; set; } = null!;
    public string PayloadHash { get; set; } = null!;
    public SnapshotMetadataDto? Metadata { get; set; }
    public bool IsLatestForSource { get; set; }
    public NormalizedCountsDto Counts { get; set; } = null!;
    public bool HasNormalizedRows { get; set; }
}
