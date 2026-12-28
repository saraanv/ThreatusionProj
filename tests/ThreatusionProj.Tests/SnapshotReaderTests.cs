using System.Data;
using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application.Normalization;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;
using ThreatusionProj.Infrastructure.Normalization;

namespace ThreatusionProj.Tests;

public sealed class SnapshotReaderTests
{
    private static ThreatFusionDbContext Context()
    {
        return new ThreatFusionDbContext(new DbContextOptionsBuilder<ThreatFusionDbContext>()
            .UseNpgsql("Host=127.0.0.1;Port=1;Database=offline").Options);
    }

    private static List<object> Parse()
    {
        return new NvdNormalizationParser().Parse(new SourceRecord
        {
            Id = 42, PayloadJson = NormalizationParserTests.Fixture
        }).Rows;
    }

    private static DataTable[] Tables()
    {
        using var db = Context();
        var rows = Parse();
        long next = 1;
        foreach (var row in rows) db.Entry(row).Property("Id").CurrentValue = next++;
        db.AddRange(rows);
        var tables = new List<DataTable>();
        foreach (var query in SnapshotReader.Queries)
        {
            var entity = db.Model.FindEntityType(query.Entity)!;
            Assert.Contains($"FROM \"{entity.GetTableName()}\"", query.Sql);
            Assert.Contains("\"SourceRecordId\" = $1", query.Sql);
            var table = new DataTable();
            var columns = entity.GetProperties().Reverse().ToArray();
            foreach (var property in columns)
                table.Columns.Add(property.GetColumnName(), Nullable.GetUnderlyingType(property.ClrType) ?? property.ClrType);
            foreach (var row in rows.Where(x => x.GetType() == query.Entity).Reverse())
                table.Rows.Add(columns.Select(p => p.Name == "UrlDigest" ? "synthetic" :
                    db.Entry(row).Property(p.Name).CurrentValue ?? DBNull.Value).ToArray());
            tables.Add(table);
        }
        return tables.ToArray();
    }

    [Fact]
    public void OneBatchBindsTheSameEvidenceIdAcrossAllThirteenReads()
    {
        using var connection = new Npgsql.NpgsqlConnection();
        using var batch = SnapshotReader.CreateBatch(connection, null, 123456789012L);
        Assert.Equal(13, batch.BatchCommands.Count);
        foreach (var command in batch.BatchCommands)
        {
            Assert.Single(command.Parameters);
            Assert.Equal(123456789012L, command.Parameters[0].Value);
            Assert.DoesNotContain("123456789012", command.CommandText);
        }
    }

    [Fact]
    public async Task BatchedProjectionPreservesOwnerLinksAndDetectsDifferences()
    {
        using var db = Context();
        var tables = Tables();
        Assert.Equal(13, tables.Length);
        using var reader = new DataTableReader(tables);
        var rows = await SnapshotReader.MaterializeAsync(db, reader, default);
        Assert.All(db.ChangeTracker.Entries(), e => Assert.Equal(EntityState.Unchanged, e.State));
        Assert.Equal(NormalizationStatus.AlreadyNormalized, NormalizationRepository.Compare(db, Parse(), rows));
        var match = rows.OfType<VulnerabilityCpeMatch>().Single();
        Assert.NotNull(match.ConfigurationNode.ParentNode);
        match.Criteria += "changed";
        Assert.Equal(NormalizationStatus.Conflict, NormalizationRepository.Compare(db, Parse(), rows));
        rows.Remove(match);
        Assert.Equal(NormalizationStatus.Conflict, NormalizationRepository.Compare(db, Parse(), rows));
    }

    [Fact]
    public async Task EmptyProjectionAndIncompleteResults()
    {
        using var db = Context();
        var tables = Tables();
        foreach (var table in tables) table.Clear();
        using var reader = new DataTableReader(tables);
        var rows = await SnapshotReader.MaterializeAsync(db, reader, default);
        Assert.Equal(NormalizationStatus.Committed, NormalizationRepository.Compare(db, Parse(), rows));
        using var truncated = new DataTableReader(tables[..^1]);
        await Assert.ThrowsAsync<InvalidOperationException>(() => SnapshotReader.MaterializeAsync(db, truncated, default));
        using var cancelled = new DataTableReader(tables);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            SnapshotReader.MaterializeAsync(db, cancelled, new CancellationToken(true)));
    }
}
