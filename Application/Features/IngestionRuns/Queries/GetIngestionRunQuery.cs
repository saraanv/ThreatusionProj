using MediatR;
using ThreatusionProj.Application.DTOs.IngestionRuns;

namespace ThreatusionProj.Application.Features.IngestionRuns.Queries;

public class GetIngestionRunQuery : IRequest<IngestionRunDto?>
{
    public long Id { get; set; }
}
