using MediatR;
using ThreatusionProj.Application.DTOs.Vulnerabilities;
using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Application.Features.Vulnerabilities.Queries;

public class ListVulnerabilitiesQueryHandler : IRequestHandler<ListVulnerabilitiesQuery, PagedVulnerabilitiesDto>
{
    private readonly IVulnerabilityRepository _vulnerabilities;
    private readonly ICisaKevRepository _cisa;

    public ListVulnerabilitiesQueryHandler(IVulnerabilityRepository vulnerabilities, ICisaKevRepository cisa)
    {
        _vulnerabilities = vulnerabilities;
        _cisa = cisa;
    }

    public async Task<PagedVulnerabilitiesDto> Handle(ListVulnerabilitiesQuery request, CancellationToken cancellationToken)
    {
        var total = await _vulnerabilities.CountAsync(cancellationToken);
        var vulnerabilities = await _vulnerabilities.ListAsync(request.Page, request.PageSize, cancellationToken);
        var ids = vulnerabilities.Select(x => x.CveId).ToArray();
        var knownIds = await _cisa.GetKnownExploitedIdsAsync(ids, cancellationToken);
        var items = vulnerabilities.Select(x => VulnerabilityDtoMapper.Map(x, knownIds.Contains(x.CveId))).ToList();
        return new PagedVulnerabilitiesDto { Items = items, Page = request.Page,
            PageSize = request.PageSize, TotalCount = total };
    }
}
