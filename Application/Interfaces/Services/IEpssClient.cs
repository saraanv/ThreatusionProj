using ThreatusionProj.Application.DTOs.Epss;

namespace ThreatusionProj.Application.Interfaces.Services;

public interface IEpssClient
{
    Task<EpssObservation?> GetAsync(string cveId, DateOnly? scoreDate, CancellationToken token);
}
