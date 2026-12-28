using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application.Normalization;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;
using ThreatusionProj.Infrastructure.Normalization;

namespace ThreatusionProj.Tests;

internal sealed class LocalNormalizationRepository : INormalizationRepository
{
    private readonly Dictionary<long, List<object>> _snapshots = [];
    public bool Fail { get; set; }

    public Task<NormalizationStatus> PersistAsync(SourceRecord record, NormalizationBatch batch, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        lock (_snapshots)
        {
            if (Fail) throw new InvalidOperationException("private details");
            using var db = new ThreatFusionDbContext(new DbContextOptionsBuilder<ThreatFusionDbContext>()
                .UseNpgsql("Host=127.0.0.1;Port=1;Database=offline").Options);
            var status = NormalizationRepository.Compare(db, batch.Rows, _snapshots.GetValueOrDefault(record.Id) ?? []);
            if (status == NormalizationStatus.Committed)
            {
                db.AddRange(batch.Rows);
                Assert.Equal(batch.Rows.Count, db.ChangeTracker.Entries().Count());
                Assert.All(db.ChangeTracker.Entries(), e => Assert.Equal(EntityState.Added, e.State));
                _snapshots.Add(record.Id, batch.Rows);
            }
            return Task.FromResult(status);
        }
    }
}
