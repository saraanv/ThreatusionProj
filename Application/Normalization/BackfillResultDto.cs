namespace ThreatusionProj.Application.Normalization;

public sealed class BackfillResultDto
{
    public string? SourceCode { get; init; }
    public long AfterSourceRecordId { get; init; }
    public int Limit { get; init; }
    public int Selected { get; init; }
    public int Processed => Results.Count;
    public int Committed => Count(NormalizationStatus.Committed);
    public int AlreadyNormalized => Count(NormalizationStatus.AlreadyNormalized);
    public int NoData => Count(NormalizationStatus.NoData);
    public int Conflicts => Count(NormalizationStatus.Conflict);
    public int DigestCollisions => Count(NormalizationStatus.DigestCollision);
    public int UnsupportedProviders => Count(NormalizationStatus.UnsupportedProvider);
    public int Failed => Count(NormalizationStatus.Failed);
    public long? LastProcessedSourceRecordId => Results.LastOrDefault()?.SourceRecordId;
    public bool HasMoreResults { get; init; }
    public bool TimedOut { get; init; }
    public long ElapsedMilliseconds { get; init; }
    public IReadOnlyList<NormalizationResultDto> Results { get; init; } = [];
    public IReadOnlyDictionary<string, int> Extracted => Sum(Results.SelectMany(x => x.Extracted));
    public IReadOnlyDictionary<string, int> Persisted => Sum(Results
        .Where(x => x.Status == NormalizationStatus.Committed).SelectMany(x => x.Persisted));

    private int Count(NormalizationStatus status)
    {
        return Results.Count(r => r.Status == status);
    }

    private static Dictionary<string, int> Sum(IEnumerable<KeyValuePair<string, int>> entries)
    {
        return entries.GroupBy(x => x.Key).ToDictionary(g => g.Key, g => g.Sum(x => x.Value));
    }
}
