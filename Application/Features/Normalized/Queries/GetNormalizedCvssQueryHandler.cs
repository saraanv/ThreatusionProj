using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedCvssQueryHandler : IRequestHandler<GetNormalizedCvssQuery, NormalizedPage<CvssMetricDto>?>
{
    private readonly INormalizedIntelligenceRepository _repository;

    public GetNormalizedCvssQueryHandler(INormalizedIntelligenceRepository repository)
    {
        _repository = repository;
    }

    public async Task<NormalizedPage<CvssMetricDto>?> Handle(GetNormalizedCvssQuery request, CancellationToken cancellationToken)
    {
        return await _repository.GetCvssAsync(request.Filter, cancellationToken);
    }
}
