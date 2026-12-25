using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.Interfaces.Repositories;

public interface ISourceRecordRepository
{
    Task<HashSet<string>> GetKeysAsync(int sourceId, IReadOnlyCollection<string> cveIds, CancellationToken cancellationToken);
    void Add(SourceRecord record);
}
