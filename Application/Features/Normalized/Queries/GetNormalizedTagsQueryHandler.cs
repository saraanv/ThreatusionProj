using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedTagsQueryHandler : IRequestHandler<GetNormalizedTagsQuery, NormalizedPage<CveTagDto>?>
{
    private readonly INormalizedIntelligenceRepository _repository;

    public GetNormalizedTagsQueryHandler(INormalizedIntelligenceRepository repository)
    {
        _repository = repository;
    }

    public async Task<NormalizedPage<CveTagDto>?> Handle(GetNormalizedTagsQuery request, CancellationToken cancellationToken)
    {
        return await _repository.GetTagsAsync(request.Filter, cancellationToken);
    }
}
