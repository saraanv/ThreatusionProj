using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ThreatusionProj.Application;
using ThreatusionProj.Application.DTOs.Nvd;
using ThreatusionProj.Application.Interfaces.Services;
using ThreatusionProj.Controllers;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;
using ThreatusionProj.Infrastructure;
using ThreatusionProj.WebApi;

namespace ThreatusionProj.Tests;

public sealed class UnifiedIntelligenceTests : IAsyncLifetime
{
    private const string Cve = "CVE-2025-1234";
    private const string Path = "/api/vulnerabilities/cve-2025-1234/";
    private const string Import = "/api/nvd/import?startDate=2025-01-01&endDate=2025-01-01&resultsPerPage=1";
    private readonly FakeNvdClient _nvd = new();
    private WebApplication _app = null!;
    private HttpClient _client = null!;
    private IServiceScope _scope = null!;
    private ThreatFusionDbContext Db => _scope.ServiceProvider.GetRequiredService<ThreatFusionDbContext>();

    public async Task InitializeAsync()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Development" });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        var name = Guid.NewGuid().ToString();
        builder.Services.AddDbContext<ThreatFusionDbContext>(o => o.UseInMemoryDatabase(name));
        builder.Services.AddApplication();
        builder.Services.AddInfrastructure(builder.Configuration);
        builder.Services.AddSingleton<INvdClient>(_nvd);
        builder.Services.AddWebApi();
        builder.Services.AddControllers().AddApplicationPart(typeof(IntelligenceController).Assembly);
        _app = builder.Build();
        _app.UseWebApi();
        await _app.StartAsync();
        _scope = _app.Services.CreateScope();
        _client = new HttpClient { BaseAddress = new Uri(_app.Urls.Single()) };
    }

    public async Task DisposeAsync()
    {
        _scope.Dispose();
        _client.Dispose();
        await _app.DisposeAsync();
    }

    private SourceRecord Seed(string code, int id, int retrieved, int? day = null,
        string external = Cve, string normalized = Cve)
    {
        var provider = Db.ThreatSources.Local.SingleOrDefault(p => p.Code == code)
            ?? new ThreatSource { Code = code, Name = code + " source", IsEnabled = false };
        var record = new SourceRecord
        {
            Id = id, ThreatSource = provider, ExternalRecordId = external,
            PayloadJson = "{\"private\":" + id + "}", PayloadHash = "stored-" + id,
            RetrievedAtUtc = DateTimeOffset.UnixEpoch.AddDays(retrieved)
        };
        Db.Add(record);
        if (day.HasValue)
            Db.Add(new VulnerabilityEpssScore
            {
                Id = 1000 - id, CveId = normalized, SourceRecord = record,
                ScoreDate = new DateOnly(2025, 1, day.Value),
                EpssScore = 0.1234567891m, Percentile = 0.9999999999m
            });
        return record;
    }

    private async Task<JsonElement> Get(string path)
    {
        return await _client.GetFromJsonAsync<JsonElement>(path);
    }

    [Theory]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, true)]
    [InlineData(true, true, false)]
    [InlineData(true, false, true)]
    [InlineData(false, true, true)]
    [InlineData(true, true, true)]
    public async Task ProviderCombinations(bool nvd, bool kev, bool epss)
    {
        var expected = new List<string>();
        if (kev)
        {
            Db.Add(new CisaKevEntry { CveId = Cve, VendorProject = "Vendor" });
            Seed("CISA_KEV", 1, 1);
            expected.Add("CISA_KEV");
        }
        if (epss)
        {
            Seed("EPSS", 2, 2, 2);
            expected.Add("EPSS");
        }
        if (nvd)
        {
            Db.Add(new Vulnerability { CveId = Cve, CvssScore = 4.6, CvssSeverity = "MEDIUM" });
            Seed("NVD", 3, 3);
            expected.Add("NVD");
        }
        await Db.SaveChangesAsync();
        var result = await Get(Path + "intelligence");
        Assert.Equal(expected, result.GetProperty("availableSources").Deserialize<string[]>());
        Assert.Equal(expected.Count, result.GetProperty("evidenceCount").GetInt32());
        Assert.Equal(nvd, result.GetProperty("nvdAvailable").GetBoolean());
        Assert.Equal(nvd ? "MEDIUM" : null, result.GetProperty("cvssSeverity").GetString());
        Assert.Equal(nvd ? 4.6 : (double?)null, result.GetProperty("cvssScore").Deserialize<double?>());
        Assert.Equal(kev, result.GetProperty("cisaKevAvailable").GetBoolean());
        Assert.Equal(kev ? "Vendor" : null, result.GetProperty("vendor").GetString());
        Assert.Equal(epss, result.GetProperty("epssAvailable").GetBoolean());
        Assert.Equal(epss ? 1 : 0, result.GetProperty("epssObservationCount").GetInt32());
        Assert.DoesNotContain("private", result.GetRawText());
        if (!epss)
        {
            foreach (var key in new[] { "epssScore", "epssPercentile", "epssScoreDate", "epssEvidence" })
                Assert.Equal(JsonValueKind.Null, result.GetProperty(key).ValueKind);
            return;
        }
        Assert.Equal(0.1234567891m, result.GetProperty("epssScore").GetDecimal());
        Assert.Equal(0.9999999999m, result.GetProperty("epssPercentile").GetDecimal());
        Assert.Equal("2025-01-02", result.GetProperty("epssScoreDate").GetString());
        Assert.Equal((await Get(Path + "epss")).GetProperty("evidence").GetRawText(),
            result.GetProperty("epssEvidence").GetRawText());
    }

    [Fact]
    public async Task RawOnlyAndMismatchedScoresDoNotSupplyNormalizedIntelligence()
    {
        Seed("EPSS", 1, 1);
        await Db.SaveChangesAsync();
        var raw = await Get(Path + "intelligence");
        Assert.False(raw.GetProperty("epssAvailable").GetBoolean());
        Assert.Equal("EPSS", raw.GetProperty("availableSources")[0].GetString());
        Assert.Equal(1, raw.GetProperty("evidenceCount").GetInt32());
        Seed("EPSS", 2, 2, 1, normalized: "CVE-2025-8888");
        Seed("EPSS", 3, 3, 1, external: "CVE-2025-8888");
        Seed("OTHER", 4, 4, 1);
        await Db.SaveChangesAsync();
        Assert.Equal(0, (await Get(Path + "intelligence")).GetProperty("epssObservationCount").GetInt32());
    }

    [Fact]
    public async Task CorrectionsAndZeroKeepIndependentEvidenceTime()
    {
        Seed("EPSS", 40, 4, 2);
        Seed("EPSS", 41, 4, 2);
        Seed("EPSS", 42, 3, 2);
        var historical = Seed("EPSS", 43, 6, 1);
        Db.VulnerabilityEpssScores.Local.Single(x => x.SourceRecordId == 41).EpssScore = 0;
        await Db.SaveChangesAsync();
        var result = await Get(Path + "intelligence");
        Assert.True(result.GetProperty("epssAvailable").GetBoolean());
        Assert.Equal(0m, result.GetProperty("epssScore").GetDecimal());
        Assert.Equal(4, result.GetProperty("epssObservationCount").GetInt32());
        Assert.Equal(4, result.GetProperty("evidenceCount").GetInt32());
        Assert.Single(result.GetProperty("availableSources").EnumerateArray());
        Assert.Equal(41, result.GetProperty("epssEvidence").GetProperty("sourceRecordId").GetInt64());
        Assert.Equal(historical.RetrievedAtUtc, result.GetProperty("latestEvidenceRetrievedAtUtc").GetDateTimeOffset());
        Assert.Equal((await Get(Path + "epss")).GetProperty("evidence").GetRawText(),
            result.GetProperty("epssEvidence").GetRawText());
    }

    [Fact]
    public async Task MissingInvalidAndSwagger()
    {
        Assert.Equal(HttpStatusCode.NotFound, (await _client.GetAsync(Path + "intelligence")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest,
            (await _client.GetAsync("/api/vulnerabilities/bad/intelligence")).StatusCode);
        var doc = await Get("/swagger/v1/swagger.json");
        var operation = doc.GetProperty("paths").GetProperty("/api/vulnerabilities/{cveId}/intelligence")
            .GetProperty("get");
        Assert.Contains("VulnerabilityIntelligenceDto", operation.GetProperty("responses").GetProperty("200").GetRawText());
        var properties = doc.GetProperty("components").GetProperty("schemas")
            .GetProperty("VulnerabilityIntelligenceDto").GetProperty("properties");
        foreach (var key in new[] { "epssAvailable", "epssScore", "epssPercentile", "epssScoreDate",
            "epssEvidence", "epssObservationCount" })
            Assert.True(properties.TryGetProperty(key, out _));
        foreach (var key in new[] { "epssScore", "epssPercentile", "epssScoreDate", "epssEvidence" })
            Assert.True(properties.GetProperty(key).GetProperty("nullable").GetBoolean());
    }

    private void PrepareNvd(string version)
    {
        _nvd.Page = new NvdPageDto
        {
            TotalResults = 1,
            Cves = [new CveDetails { Id = Cve.ToLowerInvariant(), Published = "2025-01-01T00:00:00Z",
                RawJson = JsonSerializer.SerializeToElement(new { id = Cve, version }) }]
        };
    }

    private string Snapshot()
    {
        return JsonSerializer.Serialize(Db.SourceRecords.AsNoTracking().Where(r => r.ThreatSource.Code == "EPSS")
            .OrderBy(r => r.Id).Select(r => new
            {
                r.Id, r.ExternalRecordId, r.ThreatSourceId, r.PayloadHash, r.PayloadJson, r.RetrievedAtUtc
            }).ToArray()) + JsonSerializer.Serialize(Db.VulnerabilityEpssScores.AsNoTracking()
                .OrderBy(x => x.Id).ToArray());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CorrelateHistoryOnInsertReplayAndUpdate(bool bulk)
    {
        Seed("EPSS", 10, 1, 1);
        Seed("EPSS", 11, 2, 2);
        Seed("EPSS", 12, 3, 2);
        Seed("EPSS", 13, 4, 3, normalized: "CVE-2025-7777");
        Seed("EPSS", 14, 5, 3, "CVE-2025-4444", "CVE-2025-4444");
        Seed("OTHER", 15, 5);
        var other = new Vulnerability { CveId = "CVE-2025-7777" };
        Seed("EPSS", 16, 1, 1).Vulnerability = other;
        Db.Add(other);
        await Db.SaveChangesAsync();
        var original = Snapshot();
        var path = bulk ? Import.Replace("import?", "import/bulk?maxPages=1&") : Import;
        PrepareNvd("first");
        using var first = await _client.PostAsync(path, null);
        first.EnsureSuccessStatusCode();
        var id = Db.Vulnerabilities.Single(v => v.CveId == Cve).Id;
        Assert.Equal(original, Snapshot());
        var links = Db.SourceRecords.AsNoTracking().ToDictionary(x => x.Id, x => x.VulnerabilityId);
        foreach (var key in new long[] { 10, 11, 12 }) Assert.Equal(id, links[key]);
        foreach (var key in new long[] { 13, 14, 15 }) Assert.Null(links[key]);
        Assert.Equal(other.Id, links[16]);
        var run = Db.IngestionRuns.AsNoTracking().Single();
        Assert.Equal((1, 1, 0, 0, 1, 0), (run.FetchedCount, run.AddedCount, run.UpdatedCount,
            run.SkippedCount, run.EvidenceAddedCount, run.MatchedCount));
        await Get("/api/ingestion-runs/" + run.Id);
        await Get("/api/ingestion-runs?sourceCode=NVD");
        Assert.Equal("stored-10", (await Get("/api/evidence/10")).GetProperty("payloadHash").GetString());
        Assert.True((await Get("/api/evidence/10/epss")).GetProperty("linkedToNvdVulnerability").GetBoolean());

        // Simulate an EPSS commit missed by the first NVD page.
        Seed("EPSS", 20, 6, 4);
        await Db.SaveChangesAsync();
        original = Snapshot();
        using var replay = await _client.PostAsync(path, null);
        replay.EnsureSuccessStatusCode();
        Assert.Equal(id, Db.SourceRecords.AsNoTracking().Single(x => x.Id == 20).VulnerabilityId);
        var second = Db.IngestionRuns.AsNoTracking().OrderBy(r => r.Id).Last();
        Assert.Equal((0, 0, 1, 0, 0), (second.AddedCount, second.UpdatedCount,
            second.SkippedCount, second.EvidenceAddedCount, second.MatchedCount));
        PrepareNvd("changed");
        using var changed = await _client.PostAsync(path, null);
        changed.EnsureSuccessStatusCode();
        Assert.Equal(1, Db.IngestionRuns.AsNoTracking().OrderBy(r => r.Id).Last().UpdatedCount);
        Assert.Equal(original, Snapshot());
        Assert.Equal(id, Db.SourceRecords.AsNoTracking().Single(x => x.Id == 10).VulnerabilityId);
    }

    [Fact]
    public async Task InvalidNvdItemCannotTriggerLinking()
    {
        Db.Add(new Vulnerability { CveId = Cve });
        Seed("EPSS", 10, 1, 1);
        await Db.SaveChangesAsync();
        _nvd.Page = new NvdPageDto { TotalResults = 1, Cves = [new CveDetails { Id = Cve }] };
        using var response = await _client.PostAsync(Import, null);
        response.EnsureSuccessStatusCode();
        Assert.Null(Db.SourceRecords.AsNoTracking().Single().VulnerabilityId);
    }

    [Fact]
    public async Task DeletedTargetIneligible()
    {
        Db.Add(new Vulnerability { CveId = Cve, IsDeleted = true });
        Seed("EPSS", 10, 1, 1);
        await Db.SaveChangesAsync();
        PrepareNvd("new");
        using var response = await _client.PostAsync(Import, null);
        response.EnsureSuccessStatusCode();
        Assert.Null(Db.SourceRecords.AsNoTracking().Single(r => r.Id == 10).VulnerabilityId);
    }
}
