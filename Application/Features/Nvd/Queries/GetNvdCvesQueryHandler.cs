using MediatR;
using ThreatusionProj.Application.DTOs.Nvd;
using ThreatusionProj.Application.Interfaces.Services;

namespace ThreatusionProj.Application.Features.Nvd.Queries;

public class GetNvdCvesQueryHandler : IRequestHandler<GetNvdCvesQuery, IReadOnlyList<CveDto>>
{
    private readonly INvdClient _client;

    public GetNvdCvesQueryHandler(INvdClient client)
    {
        _client = client;
    }

    public async Task<IReadOnlyList<CveDto>> Handle(GetNvdCvesQuery request, CancellationToken cancellationToken)
    {
        var cves = request.CveId == null
            ? await _client.GetPageAsync(request.StartDate, request.EndDate, request.ResultsPerPage, cancellationToken)
            : (await _client.GetByCveIdAsync(request.CveId, cancellationToken)).Cves;
        return cves.Select(x => new CveDto { Id = x.Id, Published = x.Published, Status = x.Status,
            Description = x.Description, References = x.References, ReferenceCount = x.ReferenceCount,
            CvssScore = x.CvssScore, CvssSeverity = x.CvssSeverity }).ToList();
    }
}
