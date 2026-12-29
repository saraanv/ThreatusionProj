using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Configuration;
using ThreatusionProj.Application.DTOs.Nvd;
using ThreatusionProj.Application.Services;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;
using ThreatusionProj.Infrastructure.Repositories;

namespace ThreatusionProj.Tests;

public class NvdSinglePageImportTests
{
    private static CveDetails Cve(string description)
    {
        var json = "{\"id\":\"CVE-2025-1234\",\"description\":\"" + description + "\"}";
        return new CveDetails { Id = " cve-2025-1234 ", Published = "2025-01-01T00:00:00Z",
            Description = description, RawJson = JsonDocument.Parse(json).RootElement.Clone() };
    }

    private static (NvdSinglePageImportService Service, FakeNvdClient Client, ThreatFusionDbContext Db,
        ServiceProvider Provider) Create()
    {
        var options = new DbContextOptionsBuilder<ThreatFusionDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString()).Options;
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddScoped(_ => new ThreatFusionDbContext(options));
        var provider = services.BuildServiceProvider();
        var db = new ThreatFusionDbContext(options);
        var client = new FakeNvdClient();
        var tracker = new IngestionRunTracker(provider.GetRequiredService<IServiceScopeFactory>());
        var service = new NvdSinglePageImportService(client, new VulnerabilityRepository(db),
            new SourceRecordRepository(db), new CisaKevRepository(db), new ThreatSourceRepository(db),
            new IngestionRunRepository(db), new UnitOfWork(db), tracker,
            NullLogger<NvdSinglePageImportService>.Instance);
        return (service, client, db, provider);
    }

    [Fact]
    public async Task CancellationMarksRunCancelled()
    {
        var fixture = Create();
        using var provider = fixture.Provider;
        await using var db = fixture.Db;
        fixture.Client.Error = new OperationCanceledException();
        var start = new DateOnly(2025, 1, 1);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => fixture.Service.ImportAsync(
            start, start, 1, CancellationToken.None));
        Assert.Equal(IngestionRunStatus.Cancelled, (await db.IngestionRuns.SingleAsync()).Status);
    }

    [Fact]
    public async Task CancellationPreventsEpssStaging()
    {
        var fixture = Create();
        using var provider = fixture.Provider;
        await using var db = fixture.Db;
        var repo = new SourceRecordRepository(db);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => repo.StageEpssLinksAsync(
            new Dictionary<string, Vulnerability>(), new CancellationToken(true)));
        Assert.Empty(db.ChangeTracker.Entries());
    }

    [Fact]
    public async Task DatabaseFailureDoesNotCommitBatchCounters()
    {
        var fixture = Create();
        using var provider = fixture.Provider;
        await using var db = fixture.Db;
        var evidence = new SourceRecord { ExternalRecordId = "CVE-2025-1234",
            ThreatSource = new ThreatSource { Code = "EPSS" }, PayloadHash = "untouched" };
        db.Add(new VulnerabilityEpssScore { SourceRecord = evidence, CveId = evidence.ExternalRecordId });
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        fixture.Client.Page = new NvdPageDto { TotalResults = 1, Cves = [Cve("first")] };
        var tracker = new IngestionRunTracker(provider.GetRequiredService<IServiceScopeFactory>());
        var service = new NvdSinglePageImportService(fixture.Client, new VulnerabilityRepository(db),
            new SourceRecordRepository(db), new CisaKevRepository(db), new ThreatSourceRepository(db),
            new IngestionRunRepository(db), new FailingUnitOfWork(), tracker,
            NullLogger<NvdSinglePageImportService>.Instance);
        var start = new DateOnly(2025, 1, 1);
        await Assert.ThrowsAsync<InvalidOperationException>(() => service.ImportAsync(
            start, start, 1, CancellationToken.None));
        var run = await db.IngestionRuns.AsNoTracking().SingleAsync();
        Assert.Equal(IngestionRunStatus.Failed, run.Status);
        Assert.Equal(0, run.FetchedCount);
        Assert.Equal(0, run.EvidenceAddedCount);
        var staged = db.ChangeTracker.Entries<SourceRecord>().Single(x => x.Entity.Id == evidence.Id);
        Assert.Equal(new[] { "VulnerabilityId" }, staged.Properties.Where(p => p.IsModified).Select(p => p.Metadata.Name));
        Assert.Null(db.SourceRecords.AsNoTracking().Single().VulnerabilityId);
        Assert.Empty(db.Vulnerabilities.AsNoTracking());
    }

    [Fact]
    public async Task BulkStillRequestsAdditionalPages()
    {
        var fixture = Create();
        using var provider = fixture.Provider;
        await using var db = fixture.Db;
        fixture.Client.Pages = new Dictionary<int, NvdPageDto>
        {
            [0] = new NvdPageDto { StartIndex = 0, TotalResults = 2, Cves = [Cve("first")] },
            [1] = new NvdPageDto { StartIndex = 1, TotalResults = 2,
                Cves = [new CveDetails { Id = "CVE-2025-5678", Published = "2025-01-01T00:00:00Z",
                    RawJson = JsonDocument.Parse("{\"id\":\"CVE-2025-5678\"}").RootElement.Clone() }] }
        };
        var settings = new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string, string?> { ["Ingestion:Nvd:InterPageDelaySeconds"] = "0" }).Build();
        var tracker = new IngestionRunTracker(provider.GetRequiredService<IServiceScopeFactory>());
        var bulk = new NvdImportService(fixture.Client, new VulnerabilityRepository(db),
            new ThreatSourceRepository(db), new SourceRecordRepository(db), new CisaKevRepository(db),
            new UnitOfWork(db), settings, tracker, new IngestionRunRepository(db), db,
            NullLogger<NvdImportService>.Instance);
        var start = new DateOnly(2025, 1, 1);
        var result = await bulk.ImportAsync(start, start, 1, 2, CancellationToken.None);
        Assert.Equal(new[] { 0, 1 }, fixture.Client.RequestedIndexes);
        Assert.Equal(2, result.PagesProcessed);
        Assert.Equal(2, result.Saved);
    }

    [Fact]
    public async Task SinglePageStopsAtRequestedLimitAndPreservesEvidenceVersions()
    {
        var fixture = Create();
        using var provider = fixture.Provider;
        await using var db = fixture.Db;
        fixture.Client.Page = new NvdPageDto { StartIndex = 0, TotalResults = 10,
            Cves = [Cve("first")] };
        var start = new DateOnly(2025, 1, 1);
        var first = await fixture.Service.ImportAsync(start, start, 1, CancellationToken.None);
        Assert.Equal(new[] { 0 }, fixture.Client.RequestedIndexes);
        Assert.True(first.HasMoreResults);
        Assert.Equal(10, first.TotalResults);
        Assert.Equal(1, first.Saved);
        Assert.Equal(1, first.EvidenceAdded);
        Assert.Single(await db.Vulnerabilities.ToListAsync());
        Assert.Single(await db.SourceRecords.ToListAsync());
        Assert.Equal(IngestionRunStatus.Completed,
            (await db.IngestionRuns.SingleAsync(x => x.Id == first.IngestionRunId)).Status);

        var duplicate = await fixture.Service.ImportAsync(start, start, 1, CancellationToken.None);
        Assert.Equal(0, duplicate.EvidenceAdded);
        Assert.Single(await db.SourceRecords.ToListAsync());
        fixture.Client.Page = new NvdPageDto { StartIndex = 0, TotalResults = 10,
            Cves = [Cve("changed")] };
        var changed = await fixture.Service.ImportAsync(start, start, 1, CancellationToken.None);
        Assert.Equal(1, changed.EvidenceAdded);
        Assert.Equal(2, await db.SourceRecords.CountAsync());
        foreach (var record in await db.SourceRecords.ToListAsync())
            Assert.Equal(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(record.PayloadJson))),
                record.PayloadHash);
        Assert.Equal(new[] { 0, 0, 0 }, fixture.Client.RequestedIndexes);
    }

    [Fact]
    public async Task CorrelatesExistingKevEntryAndHistoricalEvidence()
    {
        var fixture = Create();
        using var provider = fixture.Provider;
        await using var db = fixture.Db;
        var source = new ThreatSource { Code = "CISA_KEV", Name = "CISA", CreatedAtUtc = DateTimeOffset.UtcNow };
        db.ThreatSources.Add(source);
        db.CisaKevEntries.Add(new CisaKevEntry { CveId = "CVE-2025-1234" });
        await db.SaveChangesAsync();
        db.SourceRecords.Add(new SourceRecord { ThreatSourceId = source.Id,
            ExternalRecordId = "CVE-2025-1234", PayloadJson = "{}", PayloadHash = "hash1",
            RetrievedAtUtc = DateTimeOffset.UtcNow });
        db.SourceRecords.Add(new SourceRecord { ThreatSourceId = source.Id,
            ExternalRecordId = "CVE-2025-1234", PayloadJson = "{ }", PayloadHash = "hash2",
            RetrievedAtUtc = DateTimeOffset.UtcNow });
        await db.SaveChangesAsync();
        fixture.Client.Page = new NvdPageDto { TotalResults = 1, Cves = [Cve("first")] };
        var start = new DateOnly(2025, 1, 1);
        var result = await fixture.Service.ImportAsync(start, start, 1, CancellationToken.None);
        Assert.Equal(1, result.Matched);
        Assert.NotNull((await db.CisaKevEntries.SingleAsync()).VulnerabilityId);
        Assert.All(await db.SourceRecords.Where(x => x.ThreatSourceId == source.Id).ToListAsync(),
            x => Assert.NotNull(x.VulnerabilityId));
    }

    [Fact]
    public async Task UpstreamFailureMarksOneRunFailed()
    {
        var fixture = Create();
        using var provider = fixture.Provider;
        await using var db = fixture.Db;
        fixture.Client.Error = new HttpRequestException("upstream failed");
        var start = new DateOnly(2025, 1, 1);
        await Assert.ThrowsAsync<HttpRequestException>(() => fixture.Service.ImportAsync(
            start, start, 1, CancellationToken.None));
        Assert.Equal(IngestionRunStatus.Failed, (await db.IngestionRuns.SingleAsync()).Status);
        Assert.Equal(new[] { 0 }, fixture.Client.RequestedIndexes);
    }
}
