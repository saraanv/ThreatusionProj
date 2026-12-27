using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Infrastructure.Repositories;

public class IngestionRunRepository : IIngestionRunRepository
{
    private readonly ThreatFusionDbContext _context;

    public IngestionRunRepository(ThreatFusionDbContext context)
    {
        _context = context;
    }

    public void Add(IngestionRun run)
    {
        _context.IngestionRuns.Add(run);
    }

    public async Task<IngestionRun?> GetTrackedAsync(long id, CancellationToken cancellationToken)
    {
        return await _context.IngestionRuns
            .SingleOrDefaultAsync(x => x.Id == id, cancellationToken);
    }

    public async Task<IngestionRun?> GetAsync(long id, CancellationToken cancellationToken)
    {
        return await _context.IngestionRuns.AsNoTracking().Include(x => x.ThreatSource)
            .SingleOrDefaultAsync(x => x.Id == id, cancellationToken);
    }

    public async Task<(IReadOnlyList<IngestionRun> Items, int TotalCount)> ListAsync(string? sourceCode,
        IngestionRunStatus? status, DateTimeOffset? fromDate, DateTimeOffset? toDate,
        int pageNumber, int pageSize, CancellationToken cancellationToken)
    {
        var query = _context.IngestionRuns.AsNoTracking().Include(x => x.ThreatSource).AsQueryable();
        if (sourceCode is not null) query = query.Where(x => x.ThreatSource.Code == sourceCode);
        if (status.HasValue) query = query.Where(x => x.Status == status.Value);
        if (fromDate.HasValue) query = query.Where(x => x.StartedAtUtc >= fromDate.Value);
        if (toDate.HasValue) query = query.Where(x => x.StartedAtUtc <= toDate.Value);
        var count = await query.CountAsync(cancellationToken);
        var items = await query.OrderByDescending(x => x.StartedAtUtc).ThenByDescending(x => x.Id)
            .Skip((pageNumber - 1) * pageSize).Take(pageSize).ToListAsync(cancellationToken);
        return (items, count);
    }
}
