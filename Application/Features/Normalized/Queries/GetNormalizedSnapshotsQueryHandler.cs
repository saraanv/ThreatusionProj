using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedSnapshotsQueryHandler : IRequestHandler<GetNormalizedSnapshotsQuery, NormalizedPage<SnapshotDto>?>
{
    private readonly INormalizedIntelligenceRepository _repository;

    public GetNormalizedSnapshotsQueryHandler(INormalizedIntelligenceRepository repository)
    {
        _repository = repository;
    }

    public async Task<NormalizedPage<SnapshotDto>?> Handle(GetNormalizedSnapshotsQuery request, CancellationToken cancellationToken)
    {
        return await _repository.GetSnapshotsAsync(request.Filter, cancellationToken);
    }
}
