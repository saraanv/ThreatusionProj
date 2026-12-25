using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.Interfaces.Repositories;

public interface IThreatSourceRepository
{
    Task<ThreatSource?> GetByCodeAsync(string code, CancellationToken cancellationToken);
    void Add(ThreatSource source);
}
