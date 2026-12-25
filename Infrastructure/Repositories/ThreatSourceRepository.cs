using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Infrastructure.Repositories;

public class ThreatSourceRepository : IThreatSourceRepository
{
    private readonly ThreatFusionDbContext _context;

    public ThreatSourceRepository(ThreatFusionDbContext context)
    {
        _context = context;
    }

    public async Task<ThreatSource?> GetByCodeAsync(string code, CancellationToken cancellationToken)
    {
        return await _context.ThreatSources.SingleOrDefaultAsync(x => x.Code == code, cancellationToken);
    }

    public void Add(ThreatSource source)
    {
        _context.ThreatSources.Add(source);
    }
}
