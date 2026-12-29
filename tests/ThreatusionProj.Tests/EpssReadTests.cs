using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ThreatusionProj.Application;
using ThreatusionProj.Application.Features.Epss.Queries;
using ThreatusionProj.Controllers;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;
using ThreatusionProj.Infrastructure;
using ThreatusionProj.Infrastructure.Repositories;
using ThreatusionProj.WebApi;

namespace ThreatusionProj.Tests;

public sealed class EpssReadTests : IAsyncLifetime
{
    private const string Cve = "CVE-2025-1234";
    private const string Latest = "/api/vulnerabilities/cve-2025-1234/epss";
    private const string History = Latest + "/history";
    private WebApplication _app = null!;
    private HttpClient _client = null!;

    public async Task InitializeAsync()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Development" });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        var name = Guid.NewGuid().ToString();
        builder.Services.AddDbContext<ThreatFusionDbContext>(o => o.UseInMemoryDatabase(name));
        builder.Services.AddApplication();
        builder.Services.AddInfrastructure(builder.Configuration);
        builder.Services.AddWebApi();
        builder.Services.AddControllers().AddApplicationPart(typeof(EpssReadController).Assembly);
        _app = builder.Build();
        _app.UseWebApi();
        await using var scope = _app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ThreatFusionDbContext>();
        var provider = new ThreatSource { Code = "EPSS", Name = "FIRST EPSS", IsEnabled = false };
        var other = new ThreatSource { Code = "NVD" };
        var linked = new Vulnerability { Id = 7, CveId = Cve };
        db.Add(linked);

        void Seed(int id, int day, int retrieval, ThreatSource source, string cve = Cve)
        {
            var record = new SourceRecord
            {
                Id = id, ThreatSource = source, ExternalRecordId = cve,
                VulnerabilityId = cve == Cve ? 7 : null,
                RetrievedAtUtc = DateTimeOffset.UnixEpoch.AddDays(retrieval),
                PayloadHash = "stored-" + id, PayloadJson = "private"
            };
            db.Add(record);
            if (day == 0) return;
            db.Add(new VulnerabilityEpssScore
            {
                Id = 1000 - id, CveId = cve, ScoreDate = new DateOnly(2025, 1, day),
                EpssScore = 0.1234567891m, Percentile = 0.9999999999m, SourceRecord = record
            });
        }

        Seed(91, 1, 10, provider);
        Seed(30, 2, 4, provider);
        Seed(31, 2, 4, provider);
        Seed(90, 2, 3, provider);
        Seed(40, 3, 5, provider);
        Seed(41, 3, 5, provider);
        Seed(89, 3, 1, provider);
        Seed(99, 4, 20, other);
        Seed(98, 0, 20, provider);
        Seed(97, 5, 30, provider, "CVE-2025-9999");
        await db.SaveChangesAsync();
        await _app.StartAsync();
        _client = new HttpClient { BaseAddress = new Uri(_app.Urls.Single()) };
    }

    public async Task DisposeAsync()
    {
        _client.Dispose();
        await _app.DisposeAsync();
    }

    private async Task<JsonElement> Get(string path)
    {
        var body = await _client.GetStringAsync(path);
        Assert.DoesNotContain("private", body);
        Assert.DoesNotContain("payloadJson", body);
        return JsonSerializer.Deserialize<JsonElement>(body);
    }

    private static long Record(JsonElement item)
    {
        return item.GetProperty("evidence").GetProperty("sourceRecordId").GetInt64();
    }

    [Fact]
    public async Task LatestUsesDateThenRetrievalThenEvidenceId()
    {
        var result = await Get(Latest);
        Assert.Equal(41, Record(result));
        Assert.Equal(959, result.GetProperty("id").GetInt64());
        Assert.Equal(Cve, result.GetProperty("cveId").GetString());
        Assert.Equal("2025-01-03", result.GetProperty("scoreDate").GetString());
        Assert.Equal(0.1234567891m, result.GetProperty("epssScore").GetDecimal());
        Assert.Equal(0.9999999999m, result.GetProperty("percentile").GetDecimal());
        Assert.Equal(7, result.GetProperty("vulnerabilityId").GetInt32());
        Assert.True(result.GetProperty("linkedToNvdVulnerability").GetBoolean());
        Assert.True(result.GetProperty("isLatestObservation").GetBoolean());
        Assert.False(result.TryGetProperty("payloadHash", out _));
    }

    [Fact]
    public async Task UnlinkedEvidenceAcrossAllRoutes()
    {
        const string path = "/api/vulnerabilities/CVE-2025-9999/epss";
        foreach (var item in new[] { await Get(path), (await Get(path + "/history")).GetProperty("items")[0],
            await Get("/api/evidence/97/epss") })
        {
            Assert.Equal(97, Record(item));
            Assert.Equal(JsonValueKind.Null, item.GetProperty("vulnerabilityId").ValueKind);
            Assert.False(item.GetProperty("linkedToNvdVulnerability").GetBoolean());
            Assert.True(item.GetProperty("isLatestObservation").GetBoolean());
        }
    }

    [Fact]
    public async Task ExactEvidenceIncludesStoredHashAndProvenance()
    {
        var item = await Get("/api/evidence/30/epss");
        Assert.Equal(30, Record(item));
        Assert.Equal("stored-30", item.GetProperty("payloadHash").GetString());
        Assert.False(item.GetProperty("isLatestObservation").GetBoolean());
        var evidence = item.GetProperty("evidence");
        Assert.Equal("EPSS", evidence.GetProperty("sourceCode").GetString());
        Assert.Equal("FIRST EPSS", evidence.GetProperty("sourceName").GetString());
        Assert.Equal(Cve, evidence.GetProperty("externalRecordId").GetString());
        Assert.Equal(DateTimeOffset.UnixEpoch.AddDays(4), evidence.GetProperty("retrievedAtUtc").GetDateTimeOffset());
    }

    [Theory]
    [InlineData("", 7, "41,40,89,31,30,90,91")]
    [InlineData("?latestPerDate=false&pageNumber=2&pageSize=2", 7, "89,31")]
    [InlineData("?latestPerDate=true", 3, "41,31,91")]
    [InlineData("?latestPerDate=true&pageNumber=2&pageSize=1", 3, "31")]
    [InlineData("?fromDate=2025-01-02&toDate=2025-01-02", 3, "31,30,90")]
    [InlineData("?fromDate=2025-01-02", 6, "41,40,89,31,30,90")]
    [InlineData("?toDate=2025-01-02&latestPerDate=true", 2, "31,91")]
    [InlineData("?fromDate=2025-01-04", 0, "")]
    [InlineData("?pageNumber=2", 7, "")]
    public async Task HistoryOrdersAndCountsBeforePaging(string query, int count, string expected)
    {
        var result = await Get(History + query);
        Assert.Equal(count, result.GetProperty("totalCount").GetInt32());
        var items = result.GetProperty("items").EnumerateArray().ToArray();
        Assert.Equal(expected, string.Join(",", items.Select(Record)));
        foreach (var item in items)
        {
            Assert.Equal(Record(item) == 41, item.GetProperty("isLatestObservation").GetBoolean());
            Assert.False(item.TryGetProperty("payloadHash", out _));
        }
    }

    [Fact]
    public async Task MissingHistoryUsesDefaultPage()
    {
        var result = await Get("/api/vulnerabilities/CVE-2025-5555/epss/history");
        Assert.Equal(1, result.GetProperty("pageNumber").GetInt32());
        Assert.Equal(20, result.GetProperty("pageSize").GetInt32());
        Assert.Equal(0, result.GetProperty("totalCount").GetInt32());
        Assert.Empty(result.GetProperty("items").EnumerateArray());
    }

    [Theory]
    [InlineData("/api/vulnerabilities/CVE-2025-5555/epss", 404)]
    [InlineData("/api/vulnerabilities/bad/epss", 400)]
    [InlineData("/api/vulnerabilities/bad/epss/history", 400)]
    [InlineData("/api/evidence/99/epss", 404)]
    [InlineData("/api/evidence/98/epss", 404)]
    [InlineData("/api/evidence/970/epss", 404)]
    [InlineData("/api/evidence/0/epss", 400)]
    [InlineData("/api/evidence/bad/epss", 400)]
    [InlineData(History + "?fromDate=2025-1-02", 400)]
    [InlineData(History + "?toDate=2025-02-29", 400)]
    [InlineData(History + "?toDate=", 400)]
    [InlineData(History + "?fromDate=2025-01-02&toDate=2025-01-01", 400)]
    [InlineData(History + "?latestPerDate=yes", 400)]
    [InlineData(History + "?pageNumber=0", 400)]
    [InlineData(History + "?pageNumber=2147483647", 400)]
    [InlineData(History + "?pageSize=101", 400)]
    [InlineData(History + "?pageSize=0", 400)]
    public async Task ErrorResponses(string route, int status)
    {
        using var response = await _client.GetAsync(route);
        Assert.Equal(status, (int)response.StatusCode);
    }

    [Fact]
    public async Task NoTrackedEntitiesAndCancellationPropagates()
    {
        await using var scope = _app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ThreatFusionDbContext>();
        var repo = new EpssReadRepository(db);
        var query = new GetEpssHistoryQuery { CveId = Cve, PageNumber = 1, PageSize = 20 };
        await repo.GetHistoryAsync(query, default);
        await repo.GetLatestAsync(Cve, default);
        await repo.GetEvidenceAsync(30, default);
        Assert.Empty(db.ChangeTracker.Entries());
        var token = new CancellationToken(true);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => repo.GetLatestAsync(Cve, token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => repo.GetEvidenceAsync(30, token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => repo.GetHistoryAsync(query, token));
    }
}
