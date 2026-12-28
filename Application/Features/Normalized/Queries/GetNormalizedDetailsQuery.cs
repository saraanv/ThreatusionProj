using MediatR;
using ThreatusionProj.Application.DTOs.Normalized;

namespace ThreatusionProj.Application.Features.Normalized.Queries;

public sealed class GetNormalizedDetailsQuery : IRequest<DetailsDto?>
{
    public long Id { get; init; }
}
