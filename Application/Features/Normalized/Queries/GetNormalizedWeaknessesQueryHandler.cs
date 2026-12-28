using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedWeaknessesQueryHandler : IRequestHandler<GetNormalizedWeaknessesQuery, NormalizedPage<WeaknessDto>?>
{
    private readonly INormalizedIntelligenceRepository _repository;

    public GetNormalizedWeaknessesQueryHandler(INormalizedIntelligenceRepository repository)
    {
        _repository = repository;
    }

    public async Task<NormalizedPage<WeaknessDto>?> Handle(GetNormalizedWeaknessesQuery request, CancellationToken cancellationToken)
    {
        return await _repository.GetWeaknessesAsync(request.Filter, cancellationToken);
    }
}
