using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedReferencesQuery : IRequest<NormalizedPage<ReferenceDto>?>
{
    public EvidenceSelection Filter { get; init; } = null!;
}
