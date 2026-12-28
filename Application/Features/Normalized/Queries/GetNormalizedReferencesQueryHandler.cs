using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedReferencesQueryHandler : IRequestHandler<GetNormalizedReferencesQuery, NormalizedPage<ReferenceDto>?>
{
    private readonly INormalizedIntelligenceRepository _repository;

    public GetNormalizedReferencesQueryHandler(INormalizedIntelligenceRepository repository)
    {
        _repository = repository;
    }

    public async Task<NormalizedPage<ReferenceDto>?> Handle(GetNormalizedReferencesQuery request, CancellationToken cancellationToken)
    {
        return await _repository.GetReferencesAsync(request.Filter, cancellationToken);
    }
}
