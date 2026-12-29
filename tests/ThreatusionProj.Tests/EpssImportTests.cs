using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using MediatR;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ThreatusionProj.Application;
using ThreatusionProj.Application.DTOs.Epss;
using ThreatusionProj.Application.Features.Epss.Commands;
using ThreatusionProj.Application.Interfaces.Services;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Infrastructure.Repositories;
using ThreatusionProj.Controllers;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;
using ThreatusionProj.Infrastructure;
using ThreatusionProj.Infrastructure.ExternalServices.Epss;
using ThreatusionProj.WebApi;

namespace ThreatusionProj.Tests;

public sealed class EpssImportTests : IAsyncLifetime
{
    private const string Cve = "CVE-2025-1234";
    private const string Path = "/api/epss/import?cveId=cve-2025-1234";
    private const string Raw = """{ "cve":"CVE-2025-1234", "epss":"0.073420000","percentile":"0.851200000","date":"2025-01-02","extra":true }""";
    private readonly Stub _stub = new();
    private WebApplication _app = null!;
    private HttpClient _local = null!;
    private IServiceScope _scope = null!;
    private bool _failSave;
    private ThreatFusionDbContext Db => _scope.ServiceProvider.GetRequiredService<ThreatFusionDbContext>();

    private sealed class Stub : HttpMessageHandler
    {
        public string? Item = Raw;
        public HttpStatusCode Code = HttpStatusCode.OK;
        public int Calls;
        public string? Query;
        public CancellationTokenSource? Cancel;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Calls++;
            Query = request.RequestUri!.Query;
            Cancel?.Cancel();
            token.ThrowIfCancellationRequested();
            var body = $$"""{"status":"OK","status-code":200,"total":{{(Item == null ? 0 : 1)}},"offset":0,"limit":1,"data":[{{Item}}]}""";
            var response = new HttpResponseMessage(Code) { Content = new StringContent(body) };
            response.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.Zero);
            if (Code == HttpStatusCode.TooManyRequests) Code = HttpStatusCode.OK;
            return Task.FromResult(response);
        }
    }

    public async Task InitializeAsync()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Development" });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        var name = Guid.NewGuid().ToString();
        builder.Services.AddDbContext<ThreatFusionDbContext>(o => o.UseInMemoryDatabase(name));
        builder.Services.AddApplication();
        builder.Services.AddInfrastructure(builder.Configuration);
        builder.Services.AddScoped<IUnitOfWork>(services =>
        {
            var db = services.GetRequiredService<ThreatFusionDbContext>();
            if (_failSave && db.ChangeTracker.Entries<VulnerabilityEpssScore>().Any())
                return new FailingUnitOfWork();
            return new UnitOfWork(db);
        });
        builder.Services.AddHttpClient<IEpssClient, EpssClient>().ConfigurePrimaryHttpMessageHandler(() => _stub);
        builder.Services.AddWebApi();
        builder.Services.AddControllers().AddApplicationPart(typeof(EpssController).Assembly);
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

    private async Task<EpssImportResultDto> Import(string suffix = "")
    {
        using var response = await _local.PostAsync(Path + suffix, null);
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<EpssImportResultDto>())!;
    }

    [Fact]
    public async Task SwaggerIncludesEpssImportAndReads()
    {
        var swagger = await _local.GetFromJsonAsync<JsonElement>("/swagger/v1/swagger.json");
        var paths = swagger.GetProperty("paths");
        Assert.Equal(28, paths.EnumerateObject().Sum(p => p.Value.EnumerateObject().Count()));
        Assert.True(paths.GetProperty("/api/epss/import").TryGetProperty("post", out _));
        foreach (var route in new[] { "/api/vulnerabilities/{cveId}/epss",
            "/api/vulnerabilities/{cveId}/epss/history", "/api/evidence/{id}/epss" })
            Assert.True(paths.GetProperty(route).TryGetProperty("get", out _));
    }

    [Fact]
    public async Task EvidenceAndReplayPreserveOriginalItem()
    {
        var first = await Import();
        Assert.Equal("?cve=" + Cve + "&limit=1&offset=0", _stub.Query);
        Assert.Equal((1, 1, 1, 0, 0, 0), (first.Fetched, first.Added, first.EvidenceAdded,
            first.Updated, first.Skipped, first.MatchedWithNvd));
        var replay = await Import();
        Assert.Equal(first.SourceRecordId, replay.SourceRecordId);
        Assert.Equal((1, 0, 0, 1), (replay.Fetched, replay.Added, replay.EvidenceAdded, replay.Skipped));
        var record = await Db.SourceRecords.Include(r => r.ThreatSource).SingleAsync();
        Assert.Equal("EPSS", record.ThreatSource.Code);
        Assert.Equal(EpssClient.Url, record.ThreatSource.BaseUrl);
        Assert.Equal(Cve, record.ExternalRecordId);
        Assert.Equal(Raw, record.PayloadJson);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Raw))), record.PayloadHash);
        Assert.Null(record.VulnerabilityId);
        Assert.Empty(Db.Vulnerabilities);
        Assert.Equal(record.Id, Db.VulnerabilityEpssScores.Single().SourceRecordId);
        var run = Db.IngestionRuns.Single(r => r.Id == replay.IngestionRunId);
        Assert.Equal(IngestionRunStatus.Completed, run.Status);
        Assert.NotNull(run.CompletedAtUtc);
        Assert.Equal((0, 0, 1), (run.AddedCount, run.EvidenceAddedCount, run.SkippedCount));
    }

    [Fact]
    public async Task DeletedNvdRecordDoesNotReceiveNewEvidence()
    {
        Db.Add(new Vulnerability { CveId = Cve, IsDeleted = true });
        await Db.SaveChangesAsync();
        Assert.Equal(0, (await Import()).MatchedWithNvd);
        Assert.Null(Db.SourceRecords.Single().VulnerabilityId);
    }

    [Fact]
    public async Task CorrectionsAndDatesAreSeparateAndLinked()
    {
        var vulnerability = new Vulnerability { CveId = Cve };
        Db.Add(vulnerability);
        await Db.SaveChangesAsync();
        Assert.Equal(1, (await Import("&scoreDate=2025-01-02")).MatchedWithNvd);
        Assert.Contains("&date=2025-01-02", _stub.Query);
        _stub.Item = Raw.Replace("\"0.073420000\"", "1");
        Assert.Equal(1m, (await Import()).EpssScore);
        _stub.Item = Raw.Replace("01-02", "01-03");
        Assert.Equal(1, (await Import()).Added);
        Assert.Equal(3, Db.VulnerabilityEpssScores.Count());
        Assert.Equal(2, Db.VulnerabilityEpssScores.Select(x => x.ScoreDate).Distinct().Count());
        Assert.All(Db.SourceRecords, r => Assert.Equal(vulnerability.Id, r.VulnerabilityId));
    }

    [Fact]
    public async Task InvariantParsingAndThrottleRetry()
    {
        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("fr-FR");
            _stub.Code = HttpStatusCode.TooManyRequests;
            var result = await _scope.ServiceProvider.GetRequiredService<IEpssClient>()
                .GetAsync(Cve, new DateOnly(2025, 1, 2), default);
            Assert.Equal(2, _stub.Calls);
            Assert.Equal(0.07342m, result!.EpssScore);
            Assert.Equal(0.8512m, result.Percentile);
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    [Fact]
    public async Task EmptyResult()
    {
        _stub.Item = null;
        var result = await Import();
        Assert.Equal("NoData", result.Status);
        Assert.Null(result.EpssScore);
        Assert.Equal(0, result.Fetched);
        Assert.Empty(Db.SourceRecords);
    }

    [Theory]
    [InlineData("epss", "missing")]
    [InlineData("percentile", "missing")]
    [InlineData("0.073420000", "-0.1")]
    [InlineData("0.073420000", "1.1")]
    [InlineData("0.073420000", "0,1")]
    [InlineData("0.073420000", "0.12345678901")]
    [InlineData("0.851200000", "1.1")]
    [InlineData("0.851200000", "-1")]
    [InlineData("2025-01-02", "2025-02-29")]
    [InlineData("2025-01-02", "2025-01-03")]
    [InlineData("1234", "1235")]
    public async Task InvalidUpstream(string oldValue, string replacement)
    {
        _stub.Item = Raw.Replace(oldValue, replacement);
        using var response = await _local.PostAsync(Path + "&scoreDate=2025-01-02", null);
        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Empty(Db.SourceRecords);
        Assert.Equal(IngestionRunStatus.Failed, Db.IngestionRuns.Single().Status);
    }

    [Theory]
    [InlineData("")]
    [InlineData("?cveId=bad")]
    [InlineData("?cveId=CVE-2025-1234&scoreDate=")]
    [InlineData("?cveId=CVE-2025-1234&scoreDate=2025-1-2")]
    public async Task BadInputNeverStartsRun(string query)
    {
        using var response = await _local.PostAsync("/api/epss/import" + query, null);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(Db.IngestionRuns);
        Assert.Equal(0, _stub.Calls);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ConflictDoesNotRepair(bool missing)
    {
        await Import();
        var score = Db.VulnerabilityEpssScores.Single();
        if (missing) Db.Remove(score);
        else score.Percentile = 0;
        await Db.SaveChangesAsync();
        using var response = await _local.PostAsync(Path, null);
        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Single(Db.SourceRecords);
        Assert.False(Db.VulnerabilityEpssScores.Any(x => x.Percentile != 0));
        var run = Db.IngestionRuns.Single(r => r.Status == IngestionRunStatus.Failed);
        Assert.Equal((1, 0, 0), (run.FetchedCount, run.AddedCount, run.EvidenceAddedCount));
    }

    [Fact]
    public async Task DisabledProvider()
    {
        Db.Add(new ThreatSource { Code = "EPSS", IsEnabled = false });
        await Db.SaveChangesAsync();
        using var response = await _local.PostAsync(Path, null);
        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal(0, _stub.Calls);
    }

    [Fact]
    public async Task PermanentHttpFailure()
    {
        _stub.Code = HttpStatusCode.BadRequest;
        using var response = await _local.PostAsync(Path, null);
        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Equal(1, _stub.Calls);
        Assert.DoesNotContain("extra", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task FailedSaveDoesNotCountStagedChanges()
    {
        _failSave = true;
        using var response = await _local.PostAsync(Path, null);
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.DoesNotContain("simulated", await response.Content.ReadAsStringAsync());
        var run = Db.IngestionRuns.Single();
        Assert.Equal(IngestionRunStatus.Failed, run.Status);
        Assert.Equal((1, 0, 0, 0), (run.FetchedCount, run.AddedCount, run.EvidenceAddedCount, run.MatchedCount));
        Assert.Empty(Db.SourceRecords);
        Assert.Empty(Db.VulnerabilityEpssScores);
    }

    [Fact]
    public async Task CancellationFinalizesRun()
    {
        using var cancel = new CancellationTokenSource();
        _stub.Cancel = cancel;
        var sender = _scope.ServiceProvider.GetRequiredService<ISender>();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            sender.Send(new ImportEpssCommand(Cve, null), cancel.Token));
        Assert.Equal(IngestionRunStatus.Cancelled, Db.IngestionRuns.Single().Status);
        Assert.Empty(Db.SourceRecords);
    }
}
