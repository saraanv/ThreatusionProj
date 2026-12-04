namespace ThreatusionProj.Entities;

public class SourceRecord
{
    public long Id { get; set; }

    public int ThreatSourceId { get; set; }

    public int VulnerabilityId { get; set; }

    public string ExternalRecordId { get; set; } = string.Empty;

    public DateTimeOffset RetrievedAtUtc { get; set; }

    public string PayloadJson { get; set; } = string.Empty;

    public string PayloadHash { get; set; } = string.Empty;

    public ThreatSource ThreatSource { get; set; } = null!;

    public Vulnerability Vulnerability { get; set; } = null!;
}