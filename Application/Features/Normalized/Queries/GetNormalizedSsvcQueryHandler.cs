using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedSsvcQueryHandler : IRequestHandler<GetNormalizedSsvcQuery, NormalizedPage<SsvcAssessmentDto>?>
{
    private readonly INormalizedIntelligenceRepository _repository;

    public GetNormalizedSsvcQueryHandler(INormalizedIntelligenceRepository repository)
    {
        _repository = repository;
    }

    public async Task<NormalizedPage<SsvcAssessmentDto>?> Handle(GetNormalizedSsvcQuery request, CancellationToken cancellationToken)
    {
        return await _repository.GetSsvcAsync(request.Filter, cancellationToken);
    }
}
