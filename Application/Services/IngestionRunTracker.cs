using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.Services;

public class IngestionRunTracker
{
    private readonly IServiceScopeFactory _scopeFactory;

    public IngestionRunTracker(IServiceScopeFactory scopeFactory)
    {
        _scopeFactory = scopeFactory;
    }

    public async Task<(long RunId, int SourceId)> StartAsync(string code, string name, CancellationToken cancellationToken)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ThreatFusionDbContext>();
        var source = await db.ThreatSources.SingleOrDefaultAsync(x => x.Code == code, cancellationToken);
        if (source is null)
        {
            source = new ThreatSource { Code = code, Name = name, CreatedAtUtc = DateTimeOffset.UtcNow };
            db.ThreatSources.Add(source);
            await db.SaveChangesAsync(cancellationToken);
        }
        var run = new IngestionRun { ThreatSourceId = source.Id, StartedAtUtc = DateTimeOffset.UtcNow,
            Status = IngestionRunStatus.Running };
        db.IngestionRuns.Add(run);
        await db.SaveChangesAsync(cancellationToken);
        return (run.Id, source.Id);
    }

    public async Task EndAsync(long id, IngestionRunStatus status, string? safeMessage)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ThreatFusionDbContext>();
        var run = await db.IngestionRuns.SingleAsync(x => x.Id == id, CancellationToken.None);
        run.Status = status;
        run.CompletedAtUtc = DateTimeOffset.UtcNow;
        run.SanitizedErrorMessage = safeMessage;
        await db.SaveChangesAsync(CancellationToken.None);
    }

    public async Task EndBoundedAsync(long id, IngestionRunStatus status, string? safeMessage,
        TimeSpan timeout)
    {
        using var budget = new CancellationTokenSource(timeout);
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ThreatFusionDbContext>();
        var run = await db.IngestionRuns.SingleAsync(x => x.Id == id, budget.Token);
        run.Status = status;
        run.CompletedAtUtc = DateTimeOffset.UtcNow;
        run.SanitizedErrorMessage = safeMessage;
        await db.SaveChangesAsync(budget.Token);
    }
}
