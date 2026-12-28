using ThreatusionProj.Application.Interfaces.Repositories;
using System.Text.Json;
using MediatR;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ThreatusionProj.Application;
using ThreatusionProj.Application.Features.Normalization.Commands;
using ThreatusionProj.Application.Normalization;
using ThreatusionProj.Controllers;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;
using ThreatusionProj.Infrastructure;
using ThreatusionProj.WebApi;

namespace ThreatusionProj.Tests;

public sealed class NormalizationApiTests : IAsyncLifetime
{
    private WebApplication _app = null!;
    private HttpClient _client = null!;

    public async Task InitializeAsync()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Development" });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        var database = Guid.NewGuid().ToString();
        builder.Services.AddDbContext<ThreatFusionDbContext>(o => o.UseInMemoryDatabase(database));
        builder.Services.AddApplication();
        builder.Services.AddInfrastructure(builder.Configuration);
        builder.Services.AddSingleton<INormalizationRepository, ExecutionTestRepository>();
        builder.Services.AddWebApi();
        builder.Services.AddControllers().AddApplicationPart(typeof(NormalizationController).Assembly);
        _app = builder.Build();
        _app.UseWebApi();
        await using var scope = _app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ThreatFusionDbContext>();
        var providers = new[] { "NVD", "CISA_KEV", "OTHER" }.Select(code => new ThreatSource { Code = code }).ToArray();
        foreach (var id in new[] { 10, 8, 7, 6, 5, 4, 3, 2, 1 })
        {
            db.SourceRecords.Add(new SourceRecord
            {
                Id = id, ThreatSource = providers[id == 2 ? 1 : id == 5 ? 2 : 0],
                ExternalRecordId = "CVE-2025-1234", PayloadHash = id.ToString(),
                PayloadJson = id switch
                {
                    2 => """{"product":"sample"}""",
                    3 => "{private",
                    4 => "{}",
                    _ => """{"references":[{"url":"https://example.org"}]}"""
                }
            });
        }
        await db.SaveChangesAsync();
        await _app.StartAsync();
        _client = new HttpClient { BaseAddress = new Uri(_app.Urls.Single()) };
    }

    public async Task DisposeAsync()
    {
        _client.Dispose();
        await _app.DisposeAsync();
    }

    private async Task<JsonElement> Post(string url, int status = 200)
    {
        using var response = await _client.PostAsync("/api/normalization/" + url, null);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Equal(status, (int)response.StatusCode);
        Assert.DoesNotContain("private", body);
        Assert.DoesNotContain("payloadJson", body);
        return JsonSerializer.Deserialize<JsonElement>(body);
    }

    [Fact]
    public async Task SingleAndValidation()
    {
        await Post("evidence/0", 400);
        await Post("evidence/-1", 400);
        await Post("evidence/99", 404);
        Assert.Equal("Committed", (await Post("evidence/1")).GetProperty("status").GetString());
        Assert.True((await Post("evidence/1")).GetProperty("alreadyNormalized").GetBoolean());
        await Post("evidence/3", 422);
        Assert.Equal("NoData", (await Post("evidence/4")).GetProperty("status").GetString());
        await Post("evidence/5", 422);
        await Post("evidence/6", 409);
        await Post("evidence/7", 409);
        await Post("evidence/8", 503);
        await Post("backfill?limit=0", 400);
        await Post("backfill?limit=51", 400);
        await Post("backfill?afterSourceRecordId=-1", 400);
    }

    [Fact]
    public async Task KeysetAndFailures()
    {
        var first = await Post("backfill");
        Assert.Equal(1, first.GetProperty("selected").GetInt32());
        Assert.Equal(1, first.GetProperty("lastProcessedSourceRecordId").GetInt64());
        Assert.True(first.GetProperty("hasMoreResults").GetBoolean());
        var next = await Post("backfill?sourceCode=nvd&afterSourceRecordId=1&limit=2");
        Assert.Equal(4, next.GetProperty("lastProcessedSourceRecordId").GetInt64());
        Assert.Equal(3, next.GetProperty("results")[0].GetProperty("sourceRecordId").GetInt64());
        Assert.True(next.GetProperty("hasMoreResults").GetBoolean());
        var batch = await Post("backfill?limit=50");
        Assert.False(batch.GetProperty("hasMoreResults").GetBoolean());
        Assert.Equal(10, batch.GetProperty("lastProcessedSourceRecordId").GetInt64());
        Assert.Equal(9, batch.GetProperty("processed").GetInt32());
        foreach (var name in new[] { "alreadyNormalized", "unsupportedProviders", "digestCollisions", "conflicts", "noData" })
            Assert.Equal(1, batch.GetProperty(name).GetInt32());
        Assert.Equal(2, batch.GetProperty("failed").GetInt32());
        Assert.Equal(2, batch.GetProperty("committed").GetInt32());
        Assert.Equal(5, batch.GetProperty("extracted").GetProperty("VulnerabilityReference").GetInt32());
        Assert.Equal(1, batch.GetProperty("persisted").GetProperty("VulnerabilityReference").GetInt32());
        var empty = await Post("backfill?afterSourceRecordId=10");
        Assert.Equal(JsonValueKind.Null, empty.GetProperty("lastProcessedSourceRecordId").ValueKind);
        var kev = await Post("backfill?sourceCode=CISA_KEV");
        Assert.Equal(2, kev.GetProperty("lastProcessedSourceRecordId").GetInt64());
        Assert.False(kev.GetProperty("hasMoreResults").GetBoolean());
    }

    [Fact]
    public async Task TimeoutKeepsInterruptedRecordForNextPage()
    {
        await Post("evidence/1");
        await using var scope = _app.Services.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var repository = Assert.IsType<ExecutionTestRepository>(services.GetRequiredService<INormalizationRepository>());
        repository.BlockId = 2;
        var handler = new BackfillNormalizationCommandHandler(services.GetRequiredService<ISourceRecordRepository>(),
            services.GetRequiredService<INormalizationService>()) { ExecutionBudget = TimeSpan.FromSeconds(1) };
        var result = await handler.Handle(new BackfillNormalizationCommand(Limit: 3), CancellationToken.None);
        Assert.True(result.TimedOut);
        Assert.True(result.HasMoreResults);
        Assert.Equal(3, result.Selected);
        Assert.Equal(1, result.Processed);
        Assert.Equal(1, result.LastProcessedSourceRecordId);
        Assert.Empty(result.Persisted);
        repository.BlockId = null;
        var resumed = await Post("backfill?afterSourceRecordId=1");
        Assert.Equal(2, resumed.GetProperty("lastProcessedSourceRecordId").GetInt64());
    }

    [Fact]
    public async Task SwaggerAndCancellation()
    {
        var swagger = await _client.GetStringAsync("/swagger/v1/swagger.json");
        Assert.Contains("/api/normalization/evidence/{sourceRecordId}", swagger);
        Assert.Contains("lastProcessedSourceRecordId", swagger);
        Assert.Contains("sourceCode=CISA_KEV", swagger);
        await using var scope = _app.Services.CreateAsyncScope();
        var sender = scope.ServiceProvider.GetRequiredService<ISender>();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            sender.Send(new BackfillNormalizationCommand(), new CancellationToken(true)));
    }
}
