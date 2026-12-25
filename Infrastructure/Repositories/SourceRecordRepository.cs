using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Infrastructure.Repositories;

public class SourceRecordRepository : ISourceRecordRepository
{
    private readonly ThreatFusionDbContext _context;

    public SourceRecordRepository(ThreatFusionDbContext context)
    {
        _context = context;
    }

    public async Task<HashSet<string>> GetKeysAsync(int sourceId, IReadOnlyCollection<string> cveIds, CancellationToken cancellationToken)
    {
        var records = await _context.SourceRecords.AsNoTracking()
            .Where(x => x.ThreatSourceId == sourceId && cveIds.Contains(x.ExternalRecordId))
            .Select(x => new { x.ExternalRecordId, x.PayloadHash }).ToListAsync(cancellationToken);

        return records.Select(x => x.ExternalRecordId + "|" + x.PayloadHash)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    public void Add(SourceRecord record)
    {
        _context.SourceRecords.Add(record);
    }
}
