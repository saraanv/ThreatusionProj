using MediatR;
using ThreatusionProj.Application.DTOs.Nvd;
using ThreatusionProj.Application.Interfaces.Services;

namespace ThreatusionProj.Application.Features.Nvd.Commands;

public class ImportNvdCommandHandler : IRequestHandler<ImportNvdCommand, NvdImportResultDto>
{
    private readonly INvdImportService _importService;
    private readonly IConfiguration _configuration;

    public ImportNvdCommandHandler(INvdImportService importService, IConfiguration configuration)
    {
        _importService = importService;
        _configuration = configuration;
    }

    public async Task<NvdImportResultDto> Handle(ImportNvdCommand request, CancellationToken cancellationToken)
    {
        var maximumPages = _configuration.GetValue("Ingestion:Nvd:MaximumPages", 1000);
        var result = await _importService.ImportAsync(request.StartDate, request.EndDate,
            request.ResultsPerPage, maximumPages, cancellationToken);
        if (result.HasMoreResults)
            throw new InvalidOperationException("NVD import reached the configured page limit before completion.");
        return new NvdImportResultDto { Message = "NVD import completed.", Fetched = result.Fetched,
            Saved = result.Saved, Updated = result.Updated, Skipped = result.Skipped };
    }
}
