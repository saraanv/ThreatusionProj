using MediatR;
using ThreatusionProj.Application.DTOs.Epss;
using ThreatusionProj.Application.DTOs.Normalized;

namespace ThreatusionProj.Application.Features.Epss.Queries;

public sealed class GetEpssHistoryQuery : IRequest<NormalizedPage<EpssScoreDto>>
{
    public string CveId { get; init; } = null!;
    public DateOnly? FromDate { get; init; }
    public DateOnly? ToDate { get; init; }
    public bool LatestPerDate { get; init; }
    public int PageNumber { get; init; }
    public int PageSize { get; init; }
}
