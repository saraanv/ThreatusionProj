using ThreatusionProj.Application.DTOs.Nvd;

namespace ThreatusionProj.Application.Interfaces.Services;

public interface INvdImportService
{
    Task<NvdBulkImportResultDto> ImportAsync(DateOnly startDate, DateOnly endDate,
        int resultsPerPage, int maxPages, CancellationToken cancellationToken, bool requireExhaustion = false);
}
