using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatusionProj.Application.Services;
using ThreatusionProj.Application.DTOs.Nvd;
using ThreatusionProj.Application.Features.CisaKev.Commands;
using System.Text.Json;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;
using ThreatusionProj.Infrastructure.ExternalServices.CisaKev;
using ThreatusionProj.Infrastructure.Repositories;

namespace ThreatusionProj.Tests;

public class CisaKevImportTests
{
    private static string Catalog(string suffix, int count = 2)
    {
        var records = Enumerable.Range(1, count).Select(i =>
            "{\"cveID\":\"cve-2025-" + (1000 + i) + "\",\"vendorProject\":\"Vendor" + suffix +
            "\",\"product\":\"Product\",\"vulnerabilityName\":\"Name\",\"dateAdded\":\"2025-01-01\",\"shortDescription\":\"Description\",\"requiredAction\":\"Patch\",\"dueDate\":\"2025-02-01\",\"knownRansomwareCampaignUse\":\"Unknown\",\"cwes\":[\"CWE-79\"]}");
        return "{\"catalogVersion\":\"1\",\"vulnerabilities\":[" + string.Join(",", records) + "]}";
    }

    private static (CisaKevImportService Service, SyntheticCisaHttpHandler Http,
        ThreatFusionDbContext Db, ServiceProvider Provider) Create(int batchSize = 1)
    {
        var options = new DbContextOptionsBuilder<ThreatFusionDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString()).Options;
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddScoped(_ => new ThreatFusionDbContext(options));
        var provider = services.BuildServiceProvider();
        var db = new ThreatFusionDbContext(options);
        var http = new SyntheticCisaHttpHandler { Body = Catalog(string.Empty) };
        var settings = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Ingestion:CisaKev:DatabaseBatchSize"] = batchSize.ToString(),
            ["Ingestion:CisaKev:OverallTimeoutSeconds"] = "30",
            ["Ingestion:Http:MaximumAttempts"] = "1"
        }).Build();
        var client = new CisaKevClient(new HttpClient(http), settings, NullLogger<CisaKevClient>.Instance);
        var tracker = new IngestionRunTracker(provider.GetRequiredService<IServiceScopeFactory>());
        var service = new CisaKevImportService(client, new CisaKevRepository(db),
            new SourceRecordRepository(db), new IngestionRunRepository(db), new UnitOfWork(db),
            tracker, settings, NullLogger<CisaKevImportService>.Instance);
        return (service, http, db, provider);
    }

    [Fact]
    public async Task DefaultLimitImportsOnlyOneRecord()
    {
        var fixture = Create();
        using var provider = fixture.Provider;
        await using var db = fixture.Db;
        var command = new ImportCisaKevCommand();
        Assert.Equal(1, command.Limit);
        var result = await fixture.Service.ImportAsync(command.Limit, CancellationToken.None);
        Assert.Equal(2, result.TotalResults);
        Assert.Equal(1, result.Fetched);
        Assert.True(result.HasMoreResults);
        Assert.Equal(1, result.Added);
        Assert.Equal(1, result.EvidenceAdded);
        Assert.Equal(1, await db.CisaKevEntries.CountAsync());
        Assert.Equal(1, await db.SourceRecords.CountAsync());
        Assert.Equal(1, fixture.Http.Requests);
        var run = await db.IngestionRuns.AsNoTracking().SingleAsync();
        Assert.Equal(IngestionRunStatus.Completed, run.Status);
        Assert.Equal(1, run.FetchedCount);
    }

    [Fact]
    public async Task ImportsInBatchesAndSkipsUnchangedEntries()
    {
        var fixture = Create();
        using var provider = fixture.Provider;
        await using var db = fixture.Db;
        var first = await fixture.Service.ImportAsync(2, CancellationToken.None);
        Assert.Equal(2, first.Fetched);
        Assert.Equal(2, first.Added);
        Assert.Equal(2, first.EvidenceAdded);
        Assert.Equal(0, first.Updated);
        Assert.Equal(2, await db.CisaKevEntries.CountAsync());
        Assert.Equal(2, await db.SourceRecords.CountAsync());
        Assert.Equal(2, (await db.IngestionRuns.AsNoTracking().SingleAsync(x => x.Id == first.IngestionRunId)).AddedCount);

        var second = await fixture.Service.ImportAsync(2, CancellationToken.None);
        Assert.Equal(0, second.Added);
        Assert.Equal(0, second.Updated);
        Assert.Equal(2, second.Skipped);
        Assert.Equal(0, second.EvidenceAdded);
        Assert.Equal(2, await db.SourceRecords.CountAsync());
        fixture.Http.Body = Catalog("Changed");
        var changed = await fixture.Service.ImportAsync(2, CancellationToken.None);
        Assert.Equal(2, changed.Updated);
        Assert.Equal(2, changed.EvidenceAdded);
        Assert.Equal(4, await db.SourceRecords.CountAsync());
        Assert.Equal(3, fixture.Http.Requests);
    }

    [Fact]
    public async Task LinksExistingNvdAndHistoricalEvidence()
    {
        var fixture = Create();
        using var provider = fixture.Provider;
        await using var db = fixture.Db;
        db.Vulnerabilities.Add(new Vulnerability { CveId = "CVE-2025-1001" });
        await db.SaveChangesAsync();
        var first = await fixture.Service.ImportAsync(2, CancellationToken.None);
        Assert.Equal(1, first.MatchedWithNvd);
        Assert.NotNull((await db.CisaKevEntries.SingleAsync(x => x.CveId == "CVE-2025-1001")).VulnerabilityId);
        Assert.Null((await db.CisaKevEntries.SingleAsync(x => x.CveId == "CVE-2025-1002")).VulnerabilityId);
        Assert.Null((await db.SourceRecords.SingleAsync(x => x.ExternalRecordId == "CVE-2025-1002")).VulnerabilityId);
    }

    [Fact]
    public async Task NvdImportedLaterLinksCisaEntryAndEvidence()
    {
        var fixture = Create();
        using var provider = fixture.Provider;
        await using var db = fixture.Db;
        await fixture.Service.ImportAsync(2, CancellationToken.None);
        var nvdClient = new FakeNvdClient
        {
            Page = new NvdPageDto { TotalResults = 1, Cves = [new CveDetails
            {
                Id = "CVE-2025-1001", Published = "2025-01-01T00:00:00Z",
                RawJson = JsonDocument.Parse("{\"id\":\"CVE-2025-1001\"}").RootElement.Clone()
            }] }
        };
        var tracker = new IngestionRunTracker(provider.GetRequiredService<IServiceScopeFactory>());
        var nvd = new NvdSinglePageImportService(nvdClient, new VulnerabilityRepository(db),
            new SourceRecordRepository(db), new CisaKevRepository(db), new ThreatSourceRepository(db),
            new IngestionRunRepository(db), new UnitOfWork(db), tracker,
            NullLogger<NvdSinglePageImportService>.Instance);
        var start = new DateOnly(2025, 1, 1);
        await nvd.ImportAsync(start, start, 1, CancellationToken.None);
        var entry = await db.CisaKevEntries.AsNoTracking().SingleAsync(x => x.CveId == "CVE-2025-1001");
        Assert.NotNull(entry.VulnerabilityId);
        Assert.NotNull((await db.SourceRecords.AsNoTracking().SingleAsync(x =>
            x.ExternalRecordId == "CVE-2025-1001" && x.ThreatSource.Code == "CISA_KEV")).VulnerabilityId);
    }

    [Fact]
    public async Task NetworkFailureMarksRunFailed()
    {
        var fixture = Create();
        using var provider = fixture.Provider;
        await using var db = fixture.Db;
        fixture.Http.StatusCode = System.Net.HttpStatusCode.ServiceUnavailable;
        await Assert.ThrowsAsync<HttpRequestException>(() => fixture.Service.ImportAsync(1, CancellationToken.None));
        Assert.Equal(IngestionRunStatus.Failed, (await db.IngestionRuns.AsNoTracking().SingleAsync()).Status);
        Assert.Equal(1, fixture.Http.Requests);
    }

    [Fact]
    public async Task TimeoutMarksRunFailed()
    {
        var fixture = Create();
        using var provider = fixture.Provider;
        await using var db = fixture.Db;
        fixture.Http.Timeout = true;
        await Assert.ThrowsAsync<TimeoutException>(() => fixture.Service.ImportAsync(1, CancellationToken.None));
        Assert.Equal(IngestionRunStatus.Failed, (await db.IngestionRuns.AsNoTracking().SingleAsync()).Status);
    }

    [Fact]
    public async Task CancellationMarksRunCancelled()
    {
        var fixture = Create();
        using var provider = fixture.Provider;
        await using var db = fixture.Db;
        using var cancellation = new CancellationTokenSource();
        fixture.Http.CancelSource = cancellation;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => fixture.Service.ImportAsync(1, cancellation.Token));
        Assert.Equal(IngestionRunStatus.Cancelled, (await db.IngestionRuns.AsNoTracking().SingleAsync()).Status);
    }

    [Fact]
    public async Task DatabaseFailureDoesNotCommitCounters()
    {
        var fixture = Create();
        using var provider = fixture.Provider;
        await using var db = fixture.Db;
        var settings = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Ingestion:CisaKev:DatabaseBatchSize"] = "1",
            ["Ingestion:CisaKev:OverallTimeoutSeconds"] = "30",
            ["Ingestion:Http:MaximumAttempts"] = "1"
        }).Build();
        var client = new CisaKevClient(new HttpClient(fixture.Http), settings, NullLogger<CisaKevClient>.Instance);
        var tracker = new IngestionRunTracker(provider.GetRequiredService<IServiceScopeFactory>());
        var service = new CisaKevImportService(client, new CisaKevRepository(db),
            new SourceRecordRepository(db), new IngestionRunRepository(db),
            new FailingUnitOfWork(), tracker, settings,
            NullLogger<CisaKevImportService>.Instance);
        await Assert.ThrowsAsync<InvalidOperationException>(() => service.ImportAsync(2, CancellationToken.None));
        var run = await db.IngestionRuns.AsNoTracking().SingleAsync();
        Assert.Equal(IngestionRunStatus.Failed, run.Status);
        Assert.Equal(0, run.FetchedCount);
        Assert.Equal(0, run.AddedCount);
        Assert.Equal(0, run.EvidenceAddedCount);
    }
}
