using ThreatusionProj.Application.DTOs.Nvd;
using ThreatusionProj.Application.Interfaces.Services;

namespace ThreatusionProj.Tests;

public class FakeNvdClient : INvdClient
{
    public List<int> RequestedIndexes { get; } = [];
    public Task<NvdPageDto> GetByCveIdAsync(string cveId, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Error != null) throw Error;
        return Task.FromResult(Page);
    }
    public NvdPageDto Page { get; set; } = new NvdPageDto();
    public Exception? Error { get; set; }
    public Dictionary<int, NvdPageDto>? Pages { get; set; }

    public Task<NvdPageDto> GetPageAtIndexAsync(DateOnly startDate, DateOnly endDate,
        int resultsPerPage, int startIndex, CancellationToken cancellationToken)
    {
        RequestedIndexes.Add(startIndex);
        cancellationToken.ThrowIfCancellationRequested();
        if (Error is not null) throw Error;
        return Task.FromResult(Pages is null ? Page : Pages[startIndex]);
    }

    public Task<IReadOnlyList<CveDetails>> GetPageAsync(DateOnly startDate, DateOnly endDate,
        int resultsPerPage, CancellationToken cancellationToken)
    {
        throw new NotSupportedException();
    }

    public Task<IReadOnlyList<CveDetails>> GetCveDetailsAsync(DateOnly startDate,
        DateOnly endDate, int resultsPerPage, CancellationToken cancellationToken)
    {
        throw new NotSupportedException();
    }
}
