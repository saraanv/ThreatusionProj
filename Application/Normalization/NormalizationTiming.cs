using System.Diagnostics;

namespace ThreatusionProj.Application.Normalization;

internal sealed class NormalizationTiming : IDisposable
{
    private readonly ILogger? _logger;
    private readonly long _id;
    private readonly int _attempt;
    private readonly Stopwatch _total = Stopwatch.StartNew();
    private string _stage;
    private long _start;

    public NormalizationTiming(ILogger? logger, long id, string stage, int attempt = 1)
    {
        _logger = logger;
        _id = id;
        _stage = stage;
        _attempt = attempt;
    }

    public void Next(string stage)
    {
        var now = _total.ElapsedMilliseconds;
        _logger?.LogInformation("Normalization {SourceRecordId} attempt {Attempt} stage {Stage} took {ElapsedMs} ms; next {NextStage}",
            _id, _attempt, _stage, now - _start, stage);
        _start = now;
        _stage = stage;
    }

    public void Dispose()
    {
        var now = _total.ElapsedMilliseconds;
        _logger?.LogInformation("Normalization {SourceRecordId} attempt {Attempt} last stage {Stage} took {ElapsedMs} ms, total {TotalMs} ms",
            _id, _attempt, _stage, now - _start, now);
    }
}
