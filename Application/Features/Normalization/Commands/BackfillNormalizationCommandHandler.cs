using System.Diagnostics;
using MediatR;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Application.Normalization;

namespace ThreatusionProj.Application.Features.Normalization.Commands;

public sealed class BackfillNormalizationCommandHandler : IRequestHandler<BackfillNormalizationCommand, BackfillResultDto>
{
    internal TimeSpan ExecutionBudget { get; init; } = TimeSpan.FromSeconds(90);
    private readonly ISourceRecordRepository _records;
    private readonly INormalizationService _service;

    private readonly ILogger<BackfillNormalizationCommandHandler>? _logger;

    public BackfillNormalizationCommandHandler(ISourceRecordRepository records, INormalizationService service,
        ILogger<BackfillNormalizationCommandHandler>? logger = null)
    {
        _logger = logger;
        _records = records;
        _service = service;
    }

    public async Task<BackfillResultDto> Handle(BackfillNormalizationCommand request, CancellationToken cancellationToken)
    {
        var clock = Stopwatch.StartNew();
        var code = request.SourceCode?.Trim().ToUpperInvariant();
        if (code is { Length: 0 or > 30 } || request.Limit is < 1 or > 50 || request.AfterSourceRecordId < 0)
            throw new ArgumentException("Invalid backfill parameters.");

        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budget.CancelAfter(ExecutionBudget);
        var token = budget.Token;
        var results = new List<NormalizationResultDto>();
        var selected = 0;
        var more = true;
        var timedOut = false;
        try
        {
            token.ThrowIfCancellationRequested();
            var candidates = await _records.GetNormalizationPageAsync(code, request.AfterSourceRecordId,
                request.Limit + 1, token);
            selected = Math.Min(request.Limit, candidates.Count);
            more = candidates.Count > selected;
            _logger?.LogInformation("Backfill after {Cursor} selected {Selected} in {SelectionMs} ms",
                request.AfterSourceRecordId, selected, clock.ElapsedMilliseconds);
            foreach (var record in candidates.Take(selected))
            {
                token.ThrowIfCancellationRequested();
                var start = clock.ElapsedMilliseconds;
                _logger?.LogInformation("Backfill starting {SourceRecordId} at {ElapsedMs} ms", record.Id, start);
                try
                {
                    results.Add(await _service.NormalizeAsync(record, token));
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
                catch (Exception)
                {
                    token.ThrowIfCancellationRequested();
                    results.Add(new NormalizationResultDto
                    {
                        SourceRecordId = record.Id, SourceCode = record.ThreatSource.Code,
                        ExternalRecordId = record.ExternalRecordId, Status = NormalizationStatus.Failed,
                        Error = "Normalization failed. Commit was not confirmed."
                    });
                }
                _logger?.LogInformation("Backfill {SourceRecordId} returned {Status} in {ElapsedMs} ms",
                    record.Id, results[^1].Status, clock.ElapsedMilliseconds - start);
            }
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested && budget.IsCancellationRequested)
        {
            timedOut = true;
        }
        finally
        {
            _logger?.LogInformation("Backfill after {Cursor} finished {Processed} of {Selected} in {ElapsedMs} ms, timeout {TimedOut}, cancelled {Cancelled}",
                request.AfterSourceRecordId, results.Count, selected, clock.ElapsedMilliseconds, timedOut,
                cancellationToken.IsCancellationRequested);
        }
        return new BackfillResultDto
        {
            SourceCode = code, AfterSourceRecordId = request.AfterSourceRecordId, Limit = request.Limit,
            Selected = selected, Results = results, HasMoreResults = more || results.Count < selected,
            TimedOut = timedOut, ElapsedMilliseconds = clock.ElapsedMilliseconds
        };
    }
}
