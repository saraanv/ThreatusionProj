using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.Interfaces.Repositories;

public interface ISourceRecordRepository
{
    Task StageEpssLinksAsync(IReadOnlyDictionary<string, Vulnerability> vulnerabilities,
        CancellationToken token);
    Task<HashSet<string>> GetKeysAsync(int sourceId, IReadOnlyCollection<string> cveIds, CancellationToken cancellationToken);
    Task<IReadOnlyList<SourceRecord>> GetUnmatchedAsync(int sourceId, IReadOnlyCollection<string> cveIds, CancellationToken cancellationToken);
    Task<SourceRecord?> GetAsync(long id, CancellationToken cancellationToken);
    Task<(IReadOnlyList<SourceRecord> Items, int TotalCount)> ListAsync(string cveId, string? sourceCode,
        int pageNumber, int pageSize, CancellationToken cancellationToken);
    Task<(int Count, DateTimeOffset? Latest, IReadOnlyList<string> Sources)> GetSummaryAsync(string cveId, CancellationToken cancellationToken);
    Task<HashSet<long>> GetLatestIdsAsync(string cveId, CancellationToken cancellationToken);
    Task<IReadOnlyList<SourceRecord>> GetNormalizationPageAsync(string? code, long after, int take, CancellationToken token);
    void Add(SourceRecord record);
}
