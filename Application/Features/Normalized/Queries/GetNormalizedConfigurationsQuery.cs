using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedConfigurationsQuery : IRequest<NormalizedPage<ConfigurationDto>?>
{
    public EvidenceSelection Filter { get; init; } = null!;
}
