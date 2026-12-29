using MediatR;
using ThreatusionProj.Application.Common.Exceptions;
using ThreatusionProj.Application.DTOs.Epss;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Application.Interfaces.Services;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.Features.Epss.Commands;

public class ImportEpssCommandHandler : IRequestHandler<ImportEpssCommand, EpssImportResultDto>
{
    private readonly IEpssClient _client;
    private readonly IEpssRepository _repository;
    private readonly ILogger<ImportEpssCommandHandler> _logger;

    public ImportEpssCommandHandler(IEpssClient client, IEpssRepository repository,
        ILogger<ImportEpssCommandHandler> logger)
    {
        _client = client;
        _repository = repository;
        _logger = logger;
    }

    public async Task<EpssImportResultDto> Handle(ImportEpssCommand request, CancellationToken token)
    {
        var cve = request.CveId?.Trim().ToUpperInvariant() ?? "";
        if (!EpssObservation.ValidCve(cve)) throw new ArgumentException(nameof(request.CveId));
        DateOnly? date = null;
        if (request.ScoreDate != null)
        {
            if (!EpssObservation.TryDate(request.ScoreDate, out var parsed))
                throw new ArgumentException(nameof(request.ScoreDate));
            date = parsed;
        }

        var run = await _repository.StartAsync(token);
        var fetched = 0;
        try
        {
            if (!run.ThreatSource.IsEnabled) throw new EpssConflictException(true);
            var observation = await _client.GetAsync(cve, date, token);
            fetched = observation == null ? 0 : 1;
            return await _repository.CompleteAsync(run.Id, cve, date, observation, token);
        }
        catch (Exception ex)
        {
            var status = ex is OperationCanceledException ? IngestionRunStatus.Cancelled : IngestionRunStatus.Failed;
            var message = ex switch
            {
                EpssConflictException conflict => conflict.Message,
                OperationCanceledException => "EPSS import cancelled.",
                TimeoutException => "EPSS import timed out.",
                HttpRequestException => "EPSS request failed or response invalid.",
                _ => "EPSS import failed."
            };
            try
            {
                await _repository.FailAsync(run.Id, fetched, status, message);
            }
            catch (Exception)
            {
                _logger.LogError("Unable to finalize EPSS run {RunId}", run.Id);
            }
            throw;
        }
    }
}
