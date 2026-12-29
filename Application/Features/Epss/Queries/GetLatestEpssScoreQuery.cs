using MediatR;
using ThreatusionProj.Application.DTOs.Epss;

namespace ThreatusionProj.Application.Features.Epss.Queries;

public sealed class GetLatestEpssScoreQuery : IRequest<EpssScoreDto?>
{
    public string CveId { get; init; } = null!;
}
