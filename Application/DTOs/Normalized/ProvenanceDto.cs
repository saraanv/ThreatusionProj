namespace ThreatusionProj.Application.DTOs.Normalized;

public class ProvenanceDto
{
    public long SourceRecordId { get; set; }
    public string SourceCode { get; set; } = null!;
    public string SourceName { get; set; } = null!;
    public string ExternalRecordId { get; set; } = null!;
    public DateTimeOffset RetrievedAtUtc { get; set; }
}
