using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Data;

namespace ThreatusionProj.Infrastructure.Repositories;

public class UnitOfWork : IUnitOfWork
{
    private readonly ThreatFusionDbContext _context;

    public UnitOfWork(ThreatFusionDbContext context)
    {
        _context = context;
    }

    public async Task<int> SaveChangesAsync(CancellationToken cancellationToken)
    {
        return await _context.SaveChangesAsync(cancellationToken);
    }
}
