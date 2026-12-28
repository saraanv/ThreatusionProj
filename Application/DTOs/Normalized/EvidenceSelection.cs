namespace ThreatusionProj.Application.DTOs.Normalized;

public class EvidenceSelection
{
    public string CveId { get; set; } = null!;
    public string? SourceCode { get; set; }
    public long? SourceRecordId { get; set; }
    public bool LatestOnly { get; set; } = true;
    public int PageNumber { get; set; } = 1;
    public int PageSize { get; set; } = 20;
}
