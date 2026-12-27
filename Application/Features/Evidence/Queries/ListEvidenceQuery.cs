using MediatR;
using ThreatusionProj.Application.DTOs.Evidence;

namespace ThreatusionProj.Application.Features.Evidence.Queries;

public class ListEvidenceQuery : IRequest<PagedEvidenceDto>
{
    public string CveId { get; set; } = string.Empty;
    public string? SourceCode { get; set; }
    public int PageNumber { get; set; } = 1;
    public int PageSize { get; set; } = 20;
}
