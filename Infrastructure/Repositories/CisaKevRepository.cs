using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Infrastructure.Repositories;

public class CisaKevRepository : ICisaKevRepository
{
    private readonly ThreatFusionDbContext _context;

    public CisaKevRepository(ThreatFusionDbContext context)
    {
        _context = context;
    }

    public async Task<Dictionary<string, CisaKevEntry>> GetTrackedByCveIdsAsync(IReadOnlyCollection<string> cveIds, CancellationToken cancellationToken)
    {
        return await _context.CisaKevEntries.Where(x => cveIds.Contains(x.CveId))
            .ToDictionaryAsync(x => x.CveId, StringComparer.OrdinalIgnoreCase, cancellationToken);
    }

    public async Task<Dictionary<string, int>> GetVulnerabilityIdsAsync(IReadOnlyCollection<string> cveIds, CancellationToken cancellationToken)
    {
        return await _context.Vulnerabilities.AsNoTracking().Where(x => cveIds.Contains(x.CveId))
            .ToDictionaryAsync(x => x.CveId, x => x.Id, StringComparer.OrdinalIgnoreCase, cancellationToken);
    }

    public async Task<IReadOnlyList<CisaKevEntry>> GetUnmatchedAsync(IReadOnlyCollection<string> cveIds, CancellationToken cancellationToken)
    {
        return await _context.CisaKevEntries.Where(x => x.VulnerabilityId == null && cveIds.Contains(x.CveId))
            .ToListAsync(cancellationToken);
    }

    public async Task<bool> IsKnownExploitedAsync(string cveId, CancellationToken cancellationToken)
    {
        return await _context.CisaKevEntries.AnyAsync(x => x.CveId == cveId, cancellationToken);
    }

    public async Task<CisaKevEntry?> GetByCveIdAsync(string cveId, CancellationToken cancellationToken)
    {
        return await _context.CisaKevEntries.AsNoTracking().SingleOrDefaultAsync(x => x.CveId == cveId, cancellationToken);
    }

    public async Task<HashSet<string>> GetKnownExploitedIdsAsync(IReadOnlyCollection<string> cveIds, CancellationToken cancellationToken)
    {
        var ids = await _context.CisaKevEntries.AsNoTracking().Where(x => cveIds.Contains(x.CveId))
            .Select(x => x.CveId).ToListAsync(cancellationToken);
        return ids.ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    public void Add(CisaKevEntry entry)
    {
        _context.CisaKevEntries.Add(entry);
    }
}
