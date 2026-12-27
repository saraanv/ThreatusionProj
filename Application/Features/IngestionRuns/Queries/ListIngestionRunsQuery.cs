using MediatR;
using ThreatusionProj.Application.DTOs.IngestionRuns;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.Features.IngestionRuns.Queries;

public class ListIngestionRunsQuery : IRequest<PagedIngestionRunsDto>
{
    public string? SourceCode { get; set; }
    public IngestionRunStatus? Status { get; set; }
    public DateTimeOffset? FromDate { get; set; }
    public DateTimeOffset? ToDate { get; set; }
    public int PageNumber { get; set; } = 1;
    public int PageSize { get; set; } = 20;
}
