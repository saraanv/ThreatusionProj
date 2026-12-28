using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedTagsQuery : IRequest<NormalizedPage<CveTagDto>?>
{
    public EvidenceSelection Filter { get; init; } = null!;
}
