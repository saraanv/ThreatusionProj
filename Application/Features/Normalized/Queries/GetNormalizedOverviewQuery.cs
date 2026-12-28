using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedOverviewQuery : IRequest<OverviewDto?>
{
    public EvidenceSelection Filter { get; init; } = null!;
}
