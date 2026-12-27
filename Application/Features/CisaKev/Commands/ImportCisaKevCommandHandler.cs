using MediatR;
using ThreatusionProj.Application.DTOs.CisaKev;
using ThreatusionProj.Application.Services;

namespace ThreatusionProj.Application.Features.CisaKev.Commands;

public class ImportCisaKevCommandHandler : IRequestHandler<ImportCisaKevCommand, CisaImportResultDto>
{
    private readonly CisaKevImportService _service;

    public ImportCisaKevCommandHandler(CisaKevImportService service)
    {
        _service = service;
    }

    public async Task<CisaImportResultDto> Handle(ImportCisaKevCommand request,
        CancellationToken cancellationToken)
    {
        return await _service.ImportAsync(request.Limit, cancellationToken);
    }
}
