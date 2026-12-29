using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using MediatR;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ThreatusionProj.Application;
using ThreatusionProj.Application.DTOs.Epss;
using ThreatusionProj.Application.Features.Nvd.Commands;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Application.Interfaces.Services;
using ThreatusionProj.Controllers;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;
using ThreatusionProj.Infrastructure;
using ThreatusionProj.Infrastructure.ExternalServices.Nvd;
using ThreatusionProj.Infrastructure.Repositories;
using ThreatusionProj.WebApi;

namespace ThreatusionProj.Tests;

public sealed class TargetedNvdTests : IAsyncLifetime
{
    private const string Cve = "CVE-2021-44228";
    private const string Target = "?cveId=cve-2021-44228";
    private const string Preview = "/api/nvd/test";
    private const string Import = "/api/nvd/import";
    private const string Raw = """{ "id":"CVE-2021-44228", "published":"2021-12-10T12:00:00Z","extra":"original" }""";
    private readonly Stub _http = new();
    private WebApplication _app = null!;
    private HttpClient _local = null!;
    private IServiceScope _scope = null!;
    private bool _fail;
    private ThreatFusionDbContext Db => _scope.ServiceProvider.GetRequiredService<ThreatFusionDbContext>();

    private sealed class Stub : HttpMessageHandler
    {
        public string Body = Envelope(Raw);
        public CancellationTokenSource? Cancel;
        public List<string> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Requests.Add(request.RequestUri!.AbsoluteUri);
            Cancel?.Cancel();
            token.ThrowIfCancellationRequested();
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(Body) });
        }
    }

    private static string Envelope(params string[] items)
    {
        var rows = string.Join(",", items.Select(item => "{\"cve\":" + item + "}"));
        return $$"""{"startIndex":0,"totalResults":{{items.Length}},"resultsPerPage":{{items.Length}},"vulnerabilities":[{{rows}}]}""";
    }

    public async Task InitializeAsync()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Development" });
        builder.Configuration.Sources.Clear();
        builder.Configuration.AddInMemoryCollection();
        builder.Configuration["Nvd:ApiKey"] = "mock-only";
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        var name = Guid.NewGuid().ToString();
        builder.Services.AddDbContext<ThreatFusionDbContext>(o => o.UseInMemoryDatabase(name));
        builder.Services.AddApplication();
        builder.Services.AddInfrastructure(builder.Configuration);
        builder.Services.AddHttpClient<INvdClient, NvdClient>().ConfigurePrimaryHttpMessageHandler(() => _http);
        builder.Services.AddScoped<IUnitOfWork>(s => _fail ? new FailingUnitOfWork() :
            new UnitOfWork(s.GetRequiredService<ThreatFusionDbContext>()));
        builder.Services.AddWebApi();
        builder.Services.AddControllers().AddApplicationPart(typeof(NvdController).Assembly);
        _app = builder.Build();
        _app.UseWebApi();
        await _app.StartAsync();
        _scope = _app.Services.CreateScope();
        _local = new HttpClient { BaseAddress = new Uri(_app.Urls.Single()) };
    }

    public async Task DisposeAsync()
    {
        _scope.Dispose();
        _local.Dispose();
        await _app.DisposeAsync();
    }

    private async Task<JsonElement> Post(string query = Target)
    {
        using var response = await _local.PostAsync(Import + query, null);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    private async Task SeedAsync()
    {
        var provider = new ThreatSource { Code = "EPSS" };
        foreach (var id in new[] { 10, 11 })
        {
            Db.Add(new VulnerabilityEpssScore
            {
                Id = id, CveId = Cve, ScoreDate = new DateOnly(2025, 1, id),
                EpssScore = 0.1234567891m, Percentile = 1,
                SourceRecord = new SourceRecord
                {
                    Id = id, ExternalRecordId = Cve, ThreatSource = provider,
                    PayloadJson = "{\"item\":" + id + "}", PayloadHash = "stored-" + id,
                    RetrievedAtUtc = DateTimeOffset.UnixEpoch.AddDays(id)
                }
            });
        }
        Db.Add(new CisaKevEntry { CveId = Cve });
        await Db.SaveChangesAsync();
        Db.ChangeTracker.Clear();
    }

    [Fact]
    public async Task TargetedNvdBeforeEpss()
    {
        await Post();
        var repo = _scope.ServiceProvider.GetRequiredService<IEpssRepository>();
        var run = await repo.StartAsync(default);
        var raw = JsonSerializer.SerializeToElement(new { cve = Cve, date = "2025-01-01", epss = "0.5", percentile = "0.7" });
        var result = await repo.CompleteAsync(run.Id, Cve, null, new EpssObservation(raw, Cve, null), default);
        Assert.Equal(1, result.MatchedWithNvd);
        Assert.Equal(Db.Vulnerabilities.Single().Id,
            Db.SourceRecords.Single(r => r.Id == result.SourceRecordId).VulnerabilityId);
    }

    [Fact]
    public async Task PreviewImportReplayAndUpdate()
    {
        await SeedAsync();
        var preview = await _local.GetFromJsonAsync<JsonElement>(Preview + Target);
        Assert.Equal(Cve, preview[0].GetProperty("id").GetString());
        Assert.Empty(Db.IngestionRuns);
        Assert.Empty(Db.Vulnerabilities);
        var first = await Post();
        Assert.Equal(1, first.GetProperty("saved").GetInt32());
        Assert.Equal(1, first.GetProperty("matched").GetInt32());
        var replay = await Post();
        Assert.Equal(1, replay.GetProperty("skipped").GetInt32());
        Assert.Equal(0, replay.GetProperty("evidenceAdded").GetInt32());
        var nvd = Db.SourceRecords.AsNoTracking().Single(r => r.ThreatSource.Code == "NVD");
        Assert.Equal(Raw, nvd.PayloadJson);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Raw))), nvd.PayloadHash);
        _http.Body = Envelope(Raw.Replace("original", "updated"));
        Assert.Equal(1, (await Post()).GetProperty("updated").GetInt32());
        Assert.Equal(4, _http.Requests.Count);
        Assert.All(_http.Requests, url => Assert.Equal("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + Cve, url));
        var vulnerability = Db.Vulnerabilities.Single();
        Assert.Equal(Cve, vulnerability.CveId);
        Assert.Equal(vulnerability.Id, Db.CisaKevEntries.Single().VulnerabilityId);
        var scores = Db.VulnerabilityEpssScores.Include(s => s.SourceRecord).OrderBy(s => s.Id).ToArray();
        Assert.Equal(new long[] { 10, 11 }, scores.Select(s => s.Id));
        foreach (var score in scores)
        {
            var record = score.SourceRecord;
            Assert.Equal(score.Id, record.Id);
            Assert.Equal(Cve, score.CveId);
            Assert.Equal(new DateOnly(2025, 1, (int)score.Id), score.ScoreDate);
            Assert.Equal(0.1234567891m, score.EpssScore);
            Assert.Equal(1m, score.Percentile);
            Assert.Equal(vulnerability.Id, record.VulnerabilityId);
            Assert.Equal("stored-" + record.Id, record.PayloadHash);
            Assert.Equal("{\"item\":" + record.Id + "}", record.PayloadJson);
            Assert.Equal(DateTimeOffset.UnixEpoch.AddDays(record.Id), record.RetrievedAtUtc);
        }
    }

    [Theory]
    [InlineData("?cveId=")]
    [InlineData("?cveId=bad")]
    [InlineData("?cveId=CVE-2021-123")]
    [InlineData("?cveId=CVE-2021-44228,CVE-2021-1234")]
    [InlineData(Target + "&cveId=CVE-2021-1234")]
    [InlineData(Target + "&startDate=2021-12-10")]
    [InlineData(Target + "&endDate=")]
    [InlineData(Target + "&resultsPerPage=1")]
    [InlineData(Target + "&startIndex=0")]
    [InlineData(Target + "&maxPages=1")]
    [InlineData("?startDate=2021-12-10&endDate=2021-12-10&cveId=")]
    public async Task RejectInvalidSelection(string query)
    {
        Assert.Equal(HttpStatusCode.BadRequest, (await _local.GetAsync(Preview + query)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _local.PostAsync(Import + query, null)).StatusCode);
        Assert.Empty(_http.Requests);
        Assert.Empty(Db.IngestionRuns);
    }

    [Fact]
    public async Task EmptyResultIsExplicit()
    {
        _http.Body = Envelope();
        Assert.Empty((await _local.GetFromJsonAsync<JsonElement>(Preview + Target)).EnumerateArray());
        var result = await Post();
        Assert.Equal(0, result.GetProperty("fetched").GetInt32());
        Assert.Equal(0, result.GetProperty("saved").GetInt32());
        Assert.Equal(IngestionRunStatus.Completed, Db.IngestionRuns.Single().Status);
        Assert.Empty(Db.SourceRecords);
        Assert.Empty(Db.Vulnerabilities);
    }

    [Theory]
    [InlineData("mismatch")]
    [InlineData("duplicate")]
    [InlineData("unexpected")]
    [InlineData("invalid")]
    [InlineData("missing")]
    [InlineData("metadata")]
    public async Task RejectUpstreamBeforePersistence(string kind)
    {
        await SeedAsync();
        var unrelated = Raw.Replace(Cve, "CVE-2021-1234");
        _http.Body = kind switch
        {
            "mismatch" => Envelope(unrelated),
            "duplicate" => Envelope(Raw, Raw),
            "unexpected" => Envelope(unrelated, Raw),
            "missing" => Envelope("{}"),
            "metadata" => Envelope(Raw).Replace("\"totalResults\":1", "\"totalResults\":2"),
            _ => "{invalid"
        };
        Assert.Equal(HttpStatusCode.BadGateway, (await _local.GetAsync(Preview + Target)).StatusCode);
        using var response = await _local.PostAsync(Import + Target, null);
        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.DoesNotContain("original", await response.Content.ReadAsStringAsync());
        Assert.Equal(IngestionRunStatus.Failed, Db.IngestionRuns.Single().Status);
        Assert.Empty(Db.Vulnerabilities);
        Assert.Equal(2, Db.SourceRecords.Count());
        Assert.All(Db.SourceRecords, r => Assert.Null(r.VulnerabilityId));
    }

    [Fact]
    public async Task CancellationMarksRun()
    {
        using var cancel = new CancellationTokenSource();
        _http.Cancel = cancel;
        var sender = _scope.ServiceProvider.GetRequiredService<ISender>();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            sender.Send(new ImportNvdCommand { CveId = Cve, ResultsPerPage = 1 }, cancel.Token));
        Assert.Equal(IngestionRunStatus.Cancelled, Db.IngestionRuns.Single().Status);
        Assert.Empty(Db.Vulnerabilities);
    }

    [Fact]
    public async Task FailedSaveLeavesEvidenceUnlinked()
    {
        await SeedAsync();
        _fail = true;
        using var response = await _local.PostAsync(Import + Target, null);
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Equal(IngestionRunStatus.Failed, Db.IngestionRuns.Single().Status);
        Assert.Empty(Db.Vulnerabilities);
        Assert.All(Db.SourceRecords, r => Assert.Null(r.VulnerabilityId));
    }

    [Fact]
    public async Task RangeDefaultsAndSwagger()
    {
        const string dates = "?startDate=2021-12-10&endDate=2021-12-10";
        await _local.GetStringAsync(Preview + dates);
        Assert.Equal(1, (await Post(dates)).GetProperty("saved").GetInt32());
        Assert.All(_http.Requests, url =>
        {
            Assert.Contains("pubStartDate=", url);
            Assert.Contains("pubEndDate=", url);
            Assert.Contains("resultsPerPage=10&startIndex=0", url);
        });
        var paths = (await _local.GetFromJsonAsync<JsonElement>("/swagger/v1/swagger.json")).GetProperty("paths");
        Assert.Equal(28, paths.EnumerateObject().Sum(p => p.Value.EnumerateObject().Count()));
        foreach (var (route, method) in new[] { (Preview, "get"), (Import, "post"), (Import + "/bulk", "post") })
        {
            var parameters = paths.GetProperty(route).GetProperty(method).GetProperty("parameters").EnumerateArray();
            var target = parameters.Where(p => p.GetProperty("name").GetString() == "cveId");
            if (route.EndsWith("/bulk")) Assert.Empty(target);
            else Assert.Contains("Single CVE", Assert.Single(target).GetProperty("description").GetString());
        }
    }
}
