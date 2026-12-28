using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Application.Normalization;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Infrastructure.Normalization;

public sealed class NormalizationRepository : INormalizationRepository
{
    private readonly IServiceScopeFactory _scopes;
    private readonly ThreatFusionDbContext _context;

    private readonly ILogger<NormalizationRepository>? _logger;

    public NormalizationRepository(IServiceScopeFactory scopes, ThreatFusionDbContext context,
        ILogger<NormalizationRepository>? logger = null)
    {
        _scopes = scopes;
        _context = context;
        _logger = logger;
    }

    public async Task<NormalizationStatus> PersistAsync(SourceRecord record, NormalizationBatch batch,
        CancellationToken token)
    {
        var strategy = _context.Database.CreateExecutionStrategy();
        var attempt = 0;
        var elapsed = System.Diagnostics.Stopwatch.StartNew();
        return await strategy.ExecuteAsync(async ct =>
        {
            attempt++;
            _logger?.LogInformation("Normalization {SourceRecordId} starting attempt {Attempt} at {ElapsedMs} ms",
                record.Id, attempt, elapsed.ElapsedMilliseconds);
            using var timing = new NormalizationTiming(_logger, record.Id, "scope", attempt);
            await using var scope = _scopes.CreateAsyncScope();
            var services = scope.ServiceProvider;
            var db = services.GetRequiredService<ThreatFusionDbContext>();
            if (attempt > 1)
            {
                // A failed save can leave generated keys on the previous graph.
                timing.Next("reparse");
                batch = services.GetServices<ISourceNormalizationParser>()
                    .Single(p => p.Code.Equals(record.ThreatSource.Code, StringComparison.OrdinalIgnoreCase))
                    .Parse(record, ct);
            }

            timing.Next("connection");
            await db.Database.OpenConnectionAsync(ct);
            timing.Next("begin");
            await using var transaction = await db.Database.BeginTransactionAsync(ct);
            timing.Next("lock-and-verify");
            var locked = await db.SourceRecords.FromSqlInterpolated($"""
                SELECT s.* FROM "SourceRecords" s
                JOIN "ThreatSources" p ON p."Id" = s."ThreatSourceId"
                WHERE s."Id" = {record.Id} AND p."Code" = {record.ThreatSource.Code}
                FOR UPDATE OF s
                """).AsNoTracking().ToListAsync(ct);
            var stored = locked.SingleOrDefault();
            if (stored == null || stored.PayloadHash != record.PayloadHash ||
                stored.PayloadJson != record.PayloadJson || stored.ExternalRecordId != record.ExternalRecordId ||
                stored.ThreatSourceId != record.ThreatSourceId)
            {
                timing.Next("identity-conflict-dispose");
                return NormalizationStatus.Conflict;
            }

            // A separate statement after acquiring the lock observes a preceding writer's commit.
            timing.Next("snapshot-batch");
            var current = await SnapshotReader.LoadAsync(db, record.Id, ct);
            timing.Next("compare");
            var status = Compare(db, batch.Rows, current);
            ct.ThrowIfCancellationRequested();
            if (status != NormalizationStatus.Committed)
            {
                timing.Next("read-transaction-dispose");
                return status;
            }

            timing.Next("save");
            db.AddRange(batch.Rows);
            var affected = await services.GetRequiredService<IUnitOfWork>().SaveChangesAsync(ct);
            if (affected != batch.Rows.Count) return NormalizationStatus.Conflict;
            timing.Next("commit");
            await transaction.CommitAsync(ct);
            timing.Next("dispose");
            return NormalizationStatus.Committed;
        }, token);
    }

    internal static NormalizationStatus Compare(ThreatFusionDbContext db, List<object> expected, List<object> current)
    {
        var target = expected.Select(row => Signature(db, row)).Order(StringComparer.Ordinal).ToArray();
        if (current.Count == 0)
            return expected.Count == 0 ? NormalizationStatus.NoData : NormalizationStatus.Committed;
        var urls = current.OfType<VulnerabilityReference>().ToDictionary(x => (x.Contributor, x.UrlDigest), x => x.Url);
        foreach (var row in expected.OfType<VulnerabilityReference>())
        {
            var digest = Convert.ToHexString(System.Security.Cryptography.MD5.HashData(
                System.Text.Encoding.UTF8.GetBytes(row.Url))).ToLowerInvariant();
            if (urls.TryGetValue((row.Contributor, digest), out var url) && url != row.Url)
                return NormalizationStatus.DigestCollision;
        }
        if (target.Length != current.Count) return NormalizationStatus.Conflict;
        return target.SequenceEqual(current.Select(row => Signature(db, row)).Order(StringComparer.Ordinal))
            ? NormalizationStatus.AlreadyNormalized : NormalizationStatus.Conflict;
    }

    // Ignore surrogate IDs. Include semantic parent identity even when a child path is unchanged.
    private static string Signature(ThreatFusionDbContext db, object row)
    {
        var type = db.Model.FindEntityType(row.GetType())!;
        var values = new List<object?> { type.Name };
        foreach (var property in type.GetProperties())
        {
            if (property.IsPrimaryKey() || property.IsForeignKey() || property.Name == "UrlDigest") continue;
            var value = property.PropertyInfo!.GetValue(row);
            if (value is string text)
            {
                if (text.Contains('\0') || text.Length > property.GetMaxLength()) throw new InvalidDataException();
                if (property.GetColumnType() == "jsonb")
                {
                    using var document = JsonDocument.Parse(text);
                    value = JsonSerializer.Serialize(document.RootElement.EnumerateObject()
                        .ToDictionary(x => x.Name, x => x.Value).OrderBy(x => x.Key, StringComparer.Ordinal));
                }
            }
            if (value is decimal score) value = score.ToString("F2", System.Globalization.CultureInfo.InvariantCulture);
            if (value is DateTimeOffset time) value = time.UtcTicks / 10;
            values.Add(value);
        }
        foreach (var navigation in type.GetNavigations())
        {
            if (navigation.TargetEntityType.ClrType == typeof(SourceRecord)) continue;
            var parent = navigation.PropertyInfo!.GetValue(row);
            if (parent is VulnerabilityReference reference)
            {
                values.Add(reference.Url);
                values.Add(reference.Contributor);
            }
            else values.Add(parent == null ? null : navigation.TargetEntityType.FindProperty("EvidencePath")?.PropertyInfo?.GetValue(parent!));
        }
        return JsonSerializer.Serialize(values);
    }
}
