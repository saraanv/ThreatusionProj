using ThreatusionProj.Application.DTOs.Nvd;

namespace ThreatusionProj.Application.Interfaces.Services;

public interface INvdClient
{
    Task<IReadOnlyList<CveDetails>> GetPageAsync(DateOnly startDate, DateOnly endDate, int resultsPerPage, CancellationToken cancellationToken);
    Task<IReadOnlyList<CveDetails>> GetCveDetailsAsync(DateOnly startDate, DateOnly endDate, int resultsPerPage, CancellationToken cancellationToken);
}
