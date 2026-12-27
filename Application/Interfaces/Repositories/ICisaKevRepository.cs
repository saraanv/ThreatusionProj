using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.Interfaces.Repositories;

public interface ICisaKevRepository
{
    Task<Dictionary<string, CisaKevEntry>> GetTrackedByCveIdsAsync(IReadOnlyCollection<string> cveIds, CancellationToken cancellationToken);
    Task<Dictionary<string, int>> GetVulnerabilityIdsAsync(IReadOnlyCollection<string> cveIds, CancellationToken cancellationToken);
    Task<IReadOnlyList<CisaKevEntry>> GetUnmatchedAsync(IReadOnlyCollection<string> cveIds, CancellationToken cancellationToken);
    Task<bool> IsKnownExploitedAsync(string cveId, CancellationToken cancellationToken);
    Task<CisaKevEntry?> GetByCveIdAsync(string cveId, CancellationToken cancellationToken);
    Task<HashSet<string>> GetKnownExploitedIdsAsync(IReadOnlyCollection<string> cveIds, CancellationToken cancellationToken);
    void Add(CisaKevEntry entry);
}
