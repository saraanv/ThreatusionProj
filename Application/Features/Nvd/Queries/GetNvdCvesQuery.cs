using MediatR;
using ThreatusionProj.Application.DTOs.Nvd;

namespace ThreatusionProj.Application.Features.Nvd.Queries;

public class GetNvdCvesQuery : IRequest<IReadOnlyList<CveDto>>
{
    public string? CveId { get; set; }
    public DateOnly StartDate { get; set; }
    public DateOnly EndDate { get; set; }
    public int ResultsPerPage { get; set; }
}
