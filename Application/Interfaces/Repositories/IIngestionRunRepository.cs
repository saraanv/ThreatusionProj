using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.Interfaces.Repositories;

public interface IIngestionRunRepository
{
    void Add(IngestionRun run);
    Task<IngestionRun?> GetTrackedAsync(long id, CancellationToken cancellationToken);
    Task<IngestionRun?> GetAsync(long id, CancellationToken cancellationToken);
    Task<(IReadOnlyList<IngestionRun> Items, int TotalCount)> ListAsync(string? sourceCode,
        IngestionRunStatus? status, DateTimeOffset? fromDate, DateTimeOffset? toDate,
        int pageNumber, int pageSize, CancellationToken cancellationToken);
}
