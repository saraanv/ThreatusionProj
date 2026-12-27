using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Tests;

public class FailingUnitOfWork : IUnitOfWork
{
    public Task<int> SaveChangesAsync(CancellationToken cancellationToken)
    {
        throw new InvalidOperationException("simulated database failure");
    }
}
