using MediatR;
using ThreatusionProj.Application.DTOs.Epss;
using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Application.Features.Epss.Queries;

public sealed class GetLatestEpssScoreQueryHandler : IRequestHandler<GetLatestEpssScoreQuery, EpssScoreDto?>
{
    private readonly IEpssReadRepository _repository;

    public GetLatestEpssScoreQueryHandler(IEpssReadRepository repository)
    {
        _repository = repository;
    }

    public async Task<EpssScoreDto?> Handle(GetLatestEpssScoreQuery request, CancellationToken cancellationToken)
    {
        return await _repository.GetLatestAsync(request.CveId, cancellationToken);
    }
}
