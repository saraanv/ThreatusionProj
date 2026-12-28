using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedSsvcQuery : IRequest<NormalizedPage<SsvcAssessmentDto>?>
{
    public EvidenceSelection Filter { get; init; } = null!;
}
