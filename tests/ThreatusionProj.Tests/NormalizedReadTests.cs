using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ThreatusionProj.Application;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Controllers;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;
using ThreatusionProj.Infrastructure;
using ThreatusionProj.Infrastructure.Normalization;
using ThreatusionProj.Infrastructure.Repositories;
using ThreatusionProj.WebApi;

namespace ThreatusionProj.Tests;

public sealed class NormalizedReadTests : IAsyncLifetime
{
    private WebApplication _app = null!;
    private HttpClient _client = null!;
    private const string Both = "/api/vulnerabilities/CVE-2025-1234/";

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
        builder.Services.AddControllers().AddApplicationPart(typeof(NormalizedIntelligenceController).Assembly);
        _app = builder.Build();
        _app.UseWebApi();
        await using var scope = _app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ThreatFusionDbContext>();
        var nvd = new ThreatSource { Code = "NVD", Name = "National" };
        var kev = new ThreatSource { Code = "CISA_KEV", Name = "Catalog" };
        foreach (var id in new[] { 1, 2, 3, 4, 5 })
        {
            var cisa = id is 3 or 4;
            var record = new SourceRecord
            {
                Id = id, ThreatSource = cisa ? kev : nvd, RetrievedAtUtc = DateTimeOffset.UnixEpoch,
                ExternalRecordId = id switch { 4 => "CVE-2025-4444", 5 => "CVE-2025-5555", _ => "CVE-2025-1234" },
                PayloadJson = "private-invalid-payload", PayloadHash = "hash-" + id
            };
            db.SourceRecords.Add(record);
            if (id == 2) continue;
            if (cisa)
                db.VulnerabilityWeaknesses.Add(new VulnerabilityWeakness
                {
                    SourceRecordId = id, EvidencePath = "$.cwes[0]", OriginalValue = "CWE-22", CweId = "CWE-22"
                });
            else
            {
                var rows = new NvdNormalizationParser().Parse(new SourceRecord
                {
                    Id = id, PayloadJson = NormalizationParserTests.Fixture
                }).Rows;
                foreach (var reference in rows.OfType<VulnerabilityReference>()) reference.UrlDigest = "hidden";
                db.AddRange(rows);
            }
        }
        db.SourceRecords.Add(new SourceRecord
        {
            Id = 6, ThreatSource = nvd, ExternalRecordId = "provider-key", PayloadJson = "private-invalid-payload",
            PayloadHash = "hash-6", Vulnerability = new Vulnerability { CveId = "CVE-2025-7777" }
        });
        db.CisaKevEntries.Add(new CisaKevEntry { CveId = "CVE-2025-6666" });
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
        var text = await _client.GetStringAsync(path);
        Assert.DoesNotContain("private-invalid-payload", text);
        Assert.DoesNotContain("urlDigest", text);
        return JsonSerializer.Deserialize<JsonElement>(text);
    }

    [Fact]
    public async Task OverviewAndCoverage()
    {
        var result = await Get(Both + "normalized");
        Assert.Equal(3, result.GetProperty("totalEvidenceCount").GetInt32());
        Assert.Equal(2, result.GetProperty("selectedEvidenceCount").GetInt32());
        Assert.Equal(1, result.GetProperty("selectedWithoutRows").GetInt32());
        Assert.Equal(0, result.GetProperty("counts").GetProperty("cvssMetric").GetInt32());
        var history = await Get(Both + "normalized?latestOnly=false");
        Assert.Equal(5, history.GetProperty("counts").GetProperty("cvssMetric").GetInt32());
        Assert.Equal(2, history.GetProperty("selectedWithRows").GetInt32());
        Assert.False((await Get("/api/vulnerabilities/CVE-2025-6666/normalized")).GetProperty("hasNormalizedRows").GetBoolean());
    }

    [Fact]
    public async Task LinkedIdentityAndExplicitFilters()
    {
        var linked = await Get("/api/vulnerabilities/cve-2025-7777/snapshots?sourceRecordId=6");
        Assert.Equal("provider-key", linked.GetProperty("items")[0].GetProperty("evidence").GetProperty("externalRecordId").GetString());
        var latest = await Get(Both + "snapshots?latestOnly=true");
        Assert.Equal(2, latest.GetProperty("totalCount").GetInt32());
        var exact = await Get(Both + "normalized?sourceRecordId=1&latestOnly=true");
        Assert.Equal(1, exact.GetProperty("selectedEvidenceCount").GetInt32());
        Assert.Equal(5, exact.GetProperty("counts").GetProperty("cvssMetric").GetInt32());
        var cisa = await Get(Both + "weaknesses?sourceCode=CISA_KEV");
        Assert.Equal(3, cisa.GetProperty("items")[0].GetProperty("evidence").GetProperty("sourceRecordId").GetInt64());
        Assert.Equal(0, (await Get(Both + "cvss?sourceCode=CISA_KEV")).GetProperty("totalCount").GetInt32());
    }

    [Fact]
    public async Task LatestAndHistory()
    {
        Assert.Equal(0, (await Get(Both + "cvss")).GetProperty("totalCount").GetInt32());
        var history = await Get(Both + "snapshots?sourceCode=nvd&pageSize=1");
        Assert.Equal(2, history.GetProperty("totalCount").GetInt32());
        var latest = history.GetProperty("items")[0];
        Assert.Equal(2, latest.GetProperty("evidence").GetProperty("sourceRecordId").GetInt64());
        Assert.True(latest.GetProperty("isLatestForSource").GetBoolean());
        Assert.False(latest.GetProperty("hasNormalizedRows").GetBoolean());
        var older = (await Get(Both + "snapshots?sourceCode=NVD&pageSize=1&pageNumber=2")).GetProperty("items")[0];
        Assert.False(older.GetProperty("isLatestForSource").GetBoolean());
        Assert.Equal("hash-1", older.GetProperty("payloadHash").GetString());
        var page = await Get(Both + "cvss?sourceRecordId=1&pageNumber=2&pageSize=2");
        Assert.Equal(5, page.GetProperty("totalCount").GetInt32());
        Assert.Equal("B", page.GetProperty("items")[1].GetProperty("contributor").GetString());
        Assert.Equal(1, (await Get("/api/vulnerabilities/CVE-2025-4444/weaknesses")).GetProperty("totalCount").GetInt32());
        Assert.Equal(5, (await Get("/api/vulnerabilities/CVE-2025-5555/cvss")).GetProperty("totalCount").GetInt32());
        Assert.Equal(0, (await Get("/api/vulnerabilities/CVE-2025-6666/cvss")).GetProperty("totalCount").GetInt32());
    }

    [Fact]
    public async Task NestedDetailsAndOwnership()
    {
        var result = await Get("/api/evidence/1/normalized");
        var metrics = result.GetProperty("cvss");
        Assert.Equal(5, metrics.GetArrayLength());
        Assert.Equal("2.0", metrics[0].GetProperty("version").GetString());
        Assert.Equal("4.0", metrics[4].GetProperty("version").GetString());
        Assert.Equal(JsonValueKind.Null, result.GetProperty("weaknesses")[2].GetProperty("cweId").ValueKind);
        Assert.Equal(2, result.GetProperty("references")[0].GetProperty("tags").GetArrayLength());
        Assert.Equal("unknown", result.GetProperty("affectedProducts")[0].GetProperty("versions")[0]
            .GetProperty("changes")[0].GetProperty("status").GetString());
        Assert.False(result.GetProperty("configurations")[0].GetProperty("nodes")[0].GetProperty("children")[0]
            .GetProperty("matches")[0].GetProperty("vulnerable").GetBoolean());
        Assert.Equal("active", result.GetProperty("ssvc")[0].GetProperty("exploitation").GetString());
        Assert.Equal("disputed", result.GetProperty("tags")[0].GetProperty("tag").GetString());
        Assert.Empty((await Get("/api/evidence/2/normalized")).GetProperty("cvss").EnumerateArray());
        foreach (var category in new[] { "references", "affected-products", "configurations", "ssvc", "tags", "weaknesses" })
        {
            var page = await Get(Both + category + "?latestOnly=false&sourceCode=NVD&pageSize=1");
            var item = page.GetProperty("items")[0];
            Assert.Equal(1, item.GetProperty("evidence").GetProperty("sourceRecordId").GetInt64());
        }
    }

    [Fact]
    public async Task ValidationAndRegistration()
    {
        foreach (var path in new[] { Both + "cvss?sourceRecordId=4", Both + "normalized?sourceRecordId=4",
            Both + "cvss?sourceCode=NVD&sourceRecordId=3", "/api/evidence/99/normalized",
            "/api/vulnerabilities/CVE-2025-9999/weaknesses" })
            Assert.Equal(404, (int)(await _client.GetAsync(path)).StatusCode);
        foreach (var path in new[] { Both + "tags?pageNumber=0", Both + "ssvc?pageSize=101",
            Both + "references?sourceCode=!", Both + "configurations?sourceRecordId=0",
            "/api/evidence/0/normalized", "/api/vulnerabilities/invalid/normalized" })
            Assert.Equal(400, (int)(await _client.GetAsync(path)).StatusCode);
        var paths = (await Get("/swagger/v1/swagger.json")).GetProperty("paths");
        Assert.Equal(24, paths.EnumerateObject().Sum(path => path.Value.EnumerateObject()
            .Count(method => method.Name is "get" or "post")));
        foreach (var route in new[] { "/api/vulnerabilities/{cveId}/cvss", "/api/vulnerabilities/{cveId}/weaknesses", "/api/vulnerabilities/{cveId}/references", "/api/vulnerabilities/{cveId}/affected-products", "/api/vulnerabilities/{cveId}/configurations", "/api/vulnerabilities/{cveId}/tags", "/api/vulnerabilities/{cveId}/ssvc", "/api/vulnerabilities/{cveId}/snapshots", "/api/vulnerabilities/{cveId}/normalized", "/api/evidence/{id}/normalized" })
            Assert.True(paths.GetProperty(route).TryGetProperty("get", out _));
    }

    [Fact]
    public async Task NoTrackingAndCancellation()
    {
        await using var scope = _app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ThreatFusionDbContext>();
        var repo = new NormalizedIntelligenceRepository(db);
        await repo.GetDetailsAsync(1, default);
        Assert.Empty(db.ChangeTracker.Entries());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            repo.GetDetailsAsync(1, new CancellationToken(true)));
    }

    [Fact]
    public void PostgreSqlTranslation()
    {
        using var db = new ThreatFusionDbContext(new DbContextOptionsBuilder<ThreatFusionDbContext>()
            .UseNpgsql("Host=127.0.0.1;Port=1;Database=offline").Options);
        var repo = new NormalizedIntelligenceRepository(db);
        var all = NormalizedEvidenceSelection.All(db, "CVE-2025-1234");
        var selected = NormalizedEvidenceSelection.Select(db, new EvidenceSelection { CveId = "CVE-2025-1234" });
        var sql = repo.Cvss(selected).Skip(1).Take(20).ToQueryString();
        Assert.DoesNotContain("PayloadJson", sql);
        Assert.DoesNotContain("VulnerabilityReferences", sql);
        Assert.Contains("LIMIT", sql);
        Assert.Contains("UNION ALL", repo.Coverage(selected).ToQueryString());
        Assert.DoesNotContain("UrlDigest", repo.References(selected).ToQueryString());
        foreach (var query in new IQueryable[] { repo.Weaknesses(selected).Take(20), repo.References(selected).Take(20),
            repo.AffectedProducts(selected).Skip(1).Take(20), repo.Configurations(selected).Skip(1).Take(20), repo.Tags(selected),
            repo.Ssvc(selected), repo.Snapshots(selected, all).Skip(1).Take(20), repo.Coverage(selected) })
        {
            var generated = query.ToQueryString();
            Assert.DoesNotContain("PayloadJson", generated);
            Assert.DoesNotContain("FOR UPDATE", generated);
        }
    }
}
