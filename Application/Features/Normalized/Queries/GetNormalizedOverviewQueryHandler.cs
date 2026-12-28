using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedOverviewQueryHandler : IRequestHandler<GetNormalizedOverviewQuery, OverviewDto?>
{
    private readonly INormalizedIntelligenceRepository _repository;

    public GetNormalizedOverviewQueryHandler(INormalizedIntelligenceRepository repository)
    {
        _repository = repository;
    }

    public async Task<OverviewDto?> Handle(GetNormalizedOverviewQuery request, CancellationToken cancellationToken)
    {
        return await _repository.GetOverviewAsync(request.Filter, cancellationToken);
    }
}
