using MediatR;
using ThreatusionProj.Application.DTOs.Nvd;

namespace ThreatusionProj.Application.Features.Nvd.Commands;

public class ImportNvdCommand : IRequest<NvdImportResultDto>
{
    public string? CveId { get; set; }
    public DateOnly StartDate { get; set; }
    public DateOnly EndDate { get; set; }
    public int ResultsPerPage { get; set; }
}
