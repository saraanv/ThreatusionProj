namespace ThreatusionProj.Application.DTOs.Evidence;

public class EvidenceListItemDto
{
    public long Id { get; set; }
    public string CveId { get; set; } = string.Empty;
    public string SourceCode { get; set; } = string.Empty;
    public string SourceName { get; set; } = string.Empty;
    public string ExternalRecordId { get; set; } = string.Empty;
    public DateTimeOffset RetrievedAtUtc { get; set; }
    public string PayloadHash { get; set; } = string.Empty;
    public bool LinkedToNvdVulnerability { get; set; }
    public bool IsLatestVersion { get; set; }
}
