namespace ThreatusionProj.Entities;

public class IngestionRun
{
    public long Id { get; set; }
    public int ThreatSourceId { get; set; }
    public ThreatSource ThreatSource { get; set; } = null!;
    public DateTimeOffset StartedAtUtc { get; set; }
    public DateTimeOffset? CompletedAtUtc { get; set; }
    public IngestionRunStatus Status { get; set; }
    public int FetchedCount { get; set; }
    public int AddedCount { get; set; }
    public int UpdatedCount { get; set; }
    public int SkippedCount { get; set; }
    public int EvidenceAddedCount { get; set; }
    public int MatchedCount { get; set; }
    public string? SanitizedErrorMessage { get; set; }
}
