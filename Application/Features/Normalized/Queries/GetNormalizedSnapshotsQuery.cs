using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedSnapshotsQuery : IRequest<NormalizedPage<SnapshotDto>?>
{
    public EvidenceSelection Filter { get; init; } = null!;
}
