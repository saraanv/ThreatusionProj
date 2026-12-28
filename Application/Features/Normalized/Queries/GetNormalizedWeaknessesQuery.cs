using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedWeaknessesQuery : IRequest<NormalizedPage<WeaknessDto>?>
{
    public EvidenceSelection Filter { get; init; } = null!;
}
