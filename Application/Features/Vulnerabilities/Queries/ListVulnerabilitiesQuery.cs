using MediatR;
using ThreatusionProj.Application.DTOs.Vulnerabilities;

namespace ThreatusionProj.Application.Features.Vulnerabilities.Queries;

public class ListVulnerabilitiesQuery : IRequest<PagedVulnerabilitiesDto>
{
    public int Page { get; set; }
    public int PageSize { get; set; }
}
