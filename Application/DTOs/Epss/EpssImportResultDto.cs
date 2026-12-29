namespace ThreatusionProj.Application.DTOs.Epss;

public record EpssImportResultDto(long IngestionRunId, string CveId, DateOnly? ScoreDate,
    int Fetched, int Added, int Updated, int Skipped, int EvidenceAdded, int MatchedWithNvd,
    long? SourceRecordId, decimal? EpssScore, decimal? Percentile, string Status);
