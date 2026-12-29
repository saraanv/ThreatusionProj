using ThreatusionProj.Application.DTOs.Epss;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.Interfaces.Repositories;

public interface IEpssRepository
{
    Task<IngestionRun> StartAsync(CancellationToken token);
    Task<EpssImportResultDto> CompleteAsync(long runId, string cveId, DateOnly? requestedDate,
        EpssObservation? observation, CancellationToken token);
    Task FailAsync(long runId, int fetched, IngestionRunStatus status, string message);
}
