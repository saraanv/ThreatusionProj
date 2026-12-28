using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedAffectedProductsQueryHandler : IRequestHandler<GetNormalizedAffectedProductsQuery, NormalizedPage<AffectedProductDto>?>
{
    private readonly INormalizedIntelligenceRepository _repository;

    public GetNormalizedAffectedProductsQueryHandler(INormalizedIntelligenceRepository repository)
    {
        _repository = repository;
    }

    public async Task<NormalizedPage<AffectedProductDto>?> Handle(GetNormalizedAffectedProductsQuery request, CancellationToken cancellationToken)
    {
        return await _repository.GetAffectedProductsAsync(request.Filter, cancellationToken);
    }
}
