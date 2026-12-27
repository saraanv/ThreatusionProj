using MediatR;
using ThreatusionProj.Application.DTOs.Evidence;

namespace ThreatusionProj.Application.Features.Evidence.Queries;

public class GetEvidenceQuery : IRequest<EvidenceDetailsDto?>
{
    public long Id { get; set; }
}
