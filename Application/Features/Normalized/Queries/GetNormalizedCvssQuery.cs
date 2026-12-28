using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedCvssQuery : IRequest<NormalizedPage<CvssMetricDto>?>
{
    public EvidenceSelection Filter { get; init; } = null!;
}
