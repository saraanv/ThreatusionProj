using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedAffectedProductsQuery : IRequest<NormalizedPage<AffectedProductDto>?>
{
    public EvidenceSelection Filter { get; init; } = null!;
}
