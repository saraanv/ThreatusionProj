using MediatR;
using ThreatusionProj.Application.DTOs.Epss;

namespace ThreatusionProj.Application.Features.Epss.Queries;

public sealed class GetEvidenceEpssQuery : IRequest<EpssScoreDto?>
{
    public long SourceRecordId { get; init; }
}
