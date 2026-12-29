using MediatR;
using ThreatusionProj.Application.DTOs.Nvd;
using ThreatusionProj.Application.Services;

namespace ThreatusionProj.Application.Features.Nvd.Commands;

public class ImportNvdCommandHandler : IRequestHandler<ImportNvdCommand, NvdImportResultDto>
{
    private readonly NvdSinglePageImportService _service;

    public ImportNvdCommandHandler(NvdSinglePageImportService service)
    {
        _service = service;
    }

    public async Task<NvdImportResultDto> Handle(ImportNvdCommand request, CancellationToken cancellationToken)
    {
        return await _service.ImportAsync(request.StartDate, request.EndDate,
            request.ResultsPerPage, cancellationToken, request.CveId);
    }
}
