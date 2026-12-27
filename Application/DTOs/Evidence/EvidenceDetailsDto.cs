namespace ThreatusionProj.Application.DTOs.Evidence;

public class EvidenceDetailsDto
{
    public long Id { get; set; }
    public string SourceCode { get; set; } = string.Empty;
    public string SourceName { get; set; } = string.Empty;
    public string ExternalRecordId { get; set; } = string.Empty;
    public string CveId { get; set; } = string.Empty;
    public int? VulnerabilityId { get; set; }
    public DateTimeOffset RetrievedAtUtc { get; set; }
    public string PayloadHash { get; set; } = string.Empty;
    public string RawPayload { get; set; } = string.Empty;
}
