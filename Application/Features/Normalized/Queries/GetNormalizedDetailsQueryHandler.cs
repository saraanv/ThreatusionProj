using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedDetailsQueryHandler : IRequestHandler<GetNormalizedDetailsQuery, DetailsDto?>
{
    private readonly INormalizedIntelligenceRepository _repository;

    public GetNormalizedDetailsQueryHandler(INormalizedIntelligenceRepository repository)
    {
        _repository = repository;
    }

    public async Task<DetailsDto?> Handle(GetNormalizedDetailsQuery request, CancellationToken cancellationToken)
    {
        return await _repository.GetDetailsAsync(request.Id, cancellationToken);
    }
}
