using MediatR;
using ThreatusionProj.Application.DTOs.Nvd;
using ThreatusionProj.Application.Interfaces.Services;

namespace ThreatusionProj.Application.Features.Nvd.Commands;

public class ImportNvdBulkCommandHandler : IRequestHandler<ImportNvdBulkCommand, NvdBulkImportResultDto>
{
    private readonly INvdImportService _importService;

    public ImportNvdBulkCommandHandler(INvdImportService importService)
    {
        _importService = importService;
    }

    public async Task<NvdBulkImportResultDto> Handle(ImportNvdBulkCommand request,
        CancellationToken cancellationToken)
    {
        return await _importService.ImportAsync(request.StartDate, request.EndDate,
            request.ResultsPerPage, request.MaxPages, cancellationToken);
    }
}
