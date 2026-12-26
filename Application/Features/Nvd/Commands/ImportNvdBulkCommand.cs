using MediatR;
using ThreatusionProj.Application.DTOs.Nvd;

namespace ThreatusionProj.Application.Features.Nvd.Commands;

public class ImportNvdBulkCommand : IRequest<NvdBulkImportResultDto>
{
    public DateOnly StartDate { get; set; }
    public DateOnly EndDate { get; set; }
    public int ResultsPerPage { get; set; }
    public int MaxPages { get; set; }
}
