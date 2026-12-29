using MediatR;
using ThreatusionProj.Application.DTOs.Epss;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Application.Features.Epss.Queries;

public sealed class GetEpssHistoryQueryHandler : IRequestHandler<GetEpssHistoryQuery, NormalizedPage<EpssScoreDto>>
{
    private readonly IEpssReadRepository _repository;

    public GetEpssHistoryQueryHandler(IEpssReadRepository repository)
    {
        _repository = repository;
    }

    public async Task<NormalizedPage<EpssScoreDto>> Handle(GetEpssHistoryQuery request, CancellationToken cancellationToken)
    {
        return await _repository.GetHistoryAsync(request, cancellationToken);
    }
}
