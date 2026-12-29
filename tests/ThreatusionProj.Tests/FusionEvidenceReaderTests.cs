using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application.Fusion;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;
using ThreatusionProj.Infrastructure.Repositories;
using static ThreatusionProj.Tests.FusionPreparationTests;

namespace ThreatusionProj.Tests;

public sealed class FusionEvidenceReaderTests
{
    private static readonly FusionRequest Request = new(Cve, Now, FusionMode.Observed);

    [Theory]
    [InlineData(FusionMode.Observed)]
    [InlineData(FusionMode.Reconstruction)]
    public void NpgsqlTranslatesBoundedQueries(FusionMode mode)
    {
        using var db = new ThreatFusionDbContext(new DbContextOptionsBuilder<ThreatFusionDbContext>()
            .UseNpgsql("Host=127.0.0.1;Port=1;Database=offline").Options);
        var reader = new FusionEvidenceReader(db);
        var request = new FusionRequest(Cve, Now, mode);
        var sizes = reader.Scope(request).Select(x => x.PayloadJson.Length).ToQueryString();
        Assert.Contains("length(", sizes);
        foreach (var sql in new[] { sizes, reader.Payloads(request).ToQueryString() })
        {
            Assert.Contains("WHERE", sql);
            Assert.Contains("ExternalRecordId", sql);
            Assert.Contains("RetrievedAtUtc", sql);
            Assert.Contains("<=", sql);
            Assert.Contains("LIMIT", sql);
            Assert.Contains("CISA_KEV", sql);
            Assert.DoesNotContain("FusionAssessments", sql);
        }
        foreach (var sql in new[] { reader.Scores([1, 2]).ToQueryString(), reader.Snapshots([1, 2]).ToQueryString(),
                     reader.Metrics([1, 2]).ToQueryString() })
        {
            Assert.Contains("WHERE", sql);
            Assert.Contains("SourceRecordId", sql);
            Assert.DoesNotContain("PayloadJson", sql);
        }
        Assert.Contains("LIMIT", reader.Metrics([1]).ToQueryString());
    }

    private static ThreatFusionDbContext Memory()
    {
        return new ThreatFusionDbContext(new DbContextOptionsBuilder<ThreatFusionDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString()).Options);
    }

    private static SourceRecord Source(EvidenceCandidate item)
    {
        return new SourceRecord
        {
            Id = item.RecordId, ThreatSourceId = item.SourceId,
            ThreatSource = new ThreatSource { Id = item.SourceId, Code = item.Code, Name = item.Code, IsEnabled = false },
            ExternalRecordId = item.ExternalId, PayloadHash = item.PayloadHash!, PayloadJson = item.PayloadJson,
            RetrievedAtUtc = item.RetrievedAtUtc
        };
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task ReadsDetachedGraphWithoutWrites(bool deleted, bool timestamp)
    {
        await using var db = Memory();
        var epss = Epss();
        var nvd = Nvd(1, 5, new Metric("", "3.1", "Primary", "alpha", 9, "HIGH", "synthetic"));
        db.Vulnerabilities.Add(new Vulnerability { CveId = Cve, Description = "test", IsDeleted = deleted,
            DeletedAt = timestamp ? Now.UtcDateTime : null });
        db.SourceRecords.AddRange(Source(nvd), Source(epss), Source(Kev()));
        db.SourceRecords.AddRange(new SourceRecord { Id = 4, ExternalRecordId = Cve, ThreatSourceId = 2,
                RetrievedAtUtc = Now.AddSeconds(1) },
            new SourceRecord { Id = 5, ExternalRecordId = "CVE-2025-0001", ThreatSourceId = 2, RetrievedAtUtc = Now });
        db.VulnerabilityEpssScores.Add(new VulnerabilityEpssScore { SourceRecordId = 2, CveId = Cve,
            ScoreDate = epss.Epss!.Date, EpssScore = 0.6m, Percentile = 0.85m });
        db.VulnerabilitySnapshotMetadata.Add(new VulnerabilitySnapshotMetadata
            { SourceRecordId = 1, LastModifiedUtc = nvd.Snapshot!.Modified });
        db.VulnerabilityCvssMetrics.Add(new VulnerabilityCvssMetric { SourceRecordId = 1, BaseScore = 9,
            Contributor = "alpha", MetricType = "Primary", Version = "3.1", EvidencePath = nvd.Metrics.Single().Value.Path,
            VectorString = "synthetic", BaseSeverity = "HIGH" });
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        db.SavingChanges += (_, _) => throw new InvalidOperationException("Unexpected save");
        var reader = new FusionEvidenceReader(db);
        var input = await reader.ReadAsync(Request, default);
        Assert.Equal(3, input.Records.Length);
        Assert.All(input.Records, x => Assert.Null(x.VulnerabilityId));
        var result = FusionPreparer.Prepare(input, new(), default);
        Assert.True(result.ListedByCutoff);
        Assert.Equal(0.6m, result.E);
        Assert.Equal(deleted || timestamp ? (decimal?)null : 0.9m, result.C);
        var raw = await reader.ReadAsync(new FusionRequest(Cve, Now, FusionMode.Reconstruction), default);
        Assert.Equal(2, FusionPreparer.Prepare(raw, new(), default).ContinuousCoverage);
        Assert.Empty(db.ChangeTracker.Entries());
        Assert.False(await db.FusionAssessments.AnyAsync());
        Assert.False(await db.FusionAssessmentEvidence.AnyAsync());
    }

    [Fact]
    public async Task ReaderFailsClosedOnLimitOrCancellation()
    {
        await using var db = Memory();
        var reader = new FusionEvidenceReader(db);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reader.ReadAsync(Request, new CancellationToken(true)));
        Assert.Empty((await reader.ReadAsync(Request, default)).Records);
        var source = Source(Kev());
        source.PayloadJson = new string('x', FusionLimits.Payload + 1);
        db.SourceRecords.Add(source);
        await db.SaveChangesAsync();
        await Assert.ThrowsAsync<InvalidDataException>(() => reader.ReadAsync(Request, default));
    }
}
