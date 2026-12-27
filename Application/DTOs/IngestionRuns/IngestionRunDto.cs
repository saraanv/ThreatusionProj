using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.DTOs.IngestionRuns;

public class IngestionRunDto
{
    public long Id { get; set; }
    public string SourceCode { get; set; } = string.Empty;
    public string SourceName { get; set; } = string.Empty;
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

    public static IngestionRunDto FromEntity(IngestionRun run)
    {
        return new IngestionRunDto { Id = run.Id, SourceCode = run.ThreatSource.Code,
            SourceName = run.ThreatSource.Name, StartedAtUtc = run.StartedAtUtc,
            CompletedAtUtc = run.CompletedAtUtc, Status = run.Status, FetchedCount = run.FetchedCount,
            AddedCount = run.AddedCount, UpdatedCount = run.UpdatedCount,
            SkippedCount = run.SkippedCount, EvidenceAddedCount = run.EvidenceAddedCount,
            MatchedCount = run.MatchedCount, SanitizedErrorMessage = run.SanitizedErrorMessage };
    }
}
