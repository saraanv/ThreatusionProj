using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedConfigurationsQueryHandler : IRequestHandler<GetNormalizedConfigurationsQuery, NormalizedPage<ConfigurationDto>?>
{
    private readonly INormalizedIntelligenceRepository _repository;

    public GetNormalizedConfigurationsQueryHandler(INormalizedIntelligenceRepository repository)
    {
        _repository = repository;
    }

    public async Task<NormalizedPage<ConfigurationDto>?> Handle(GetNormalizedConfigurationsQuery request, CancellationToken cancellationToken)
    {
        return await _repository.GetConfigurationsAsync(request.Filter, cancellationToken);
    }
}
