using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using ThreatusionProj.Application;
using ThreatusionProj.Infrastructure;
using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application.Normalization;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;
using ThreatusionProj.Infrastructure.Normalization;

namespace ThreatusionProj.Tests;

public class PostgresNormalizationTests
{
    [LocalPostgresFact]
    public async Task ConcurrentCommitsAndReplay()
    {
        await ExerciseAsync(null);
    }

    [LocalPostgresFact]
    public async Task FailureAfterSaveRollsBackSnapshot()
    {
        await ExerciseAsync(new FailAfterNormalizationSave());
    }

    private static async Task ExerciseAsync(FailAfterNormalizationSave? failure)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddApplication();
        services.AddInfrastructure(new ConfigurationBuilder().Build());
        services.AddDbContext<ThreatFusionDbContext>(options =>
        {
            if (failure != null) options.AddInterceptors(failure);
            options.UseNpgsql(
            "Host=127.0.0.1;Port=5432;Database=threatfusion_normalization_test;Username=threatfusion_test",
            pg => pg.EnableRetryOnFailure());
        });
        await using var provider = services.BuildServiceProvider();
        await using var setup = provider.CreateAsyncScope();
        var db = setup.ServiceProvider.GetRequiredService<ThreatFusionDbContext>();
        var source = await db.ThreatSources.SingleOrDefaultAsync(x => x.Code == "NVD")
            ?? new ThreatSource { Code = "NVD", Name = "Local fixture", CreatedAtUtc = DateTimeOffset.UtcNow };
        var record = new SourceRecord
        {
            ThreatSource = source, ExternalRecordId = "fixture-" + Guid.NewGuid(),
            RetrievedAtUtc = DateTimeOffset.UtcNow, PayloadJson = NormalizationParserTests.Fixture,
            PayloadHash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
                System.Text.Encoding.UTF8.GetBytes(NormalizationParserTests.Fixture)))
        };
        db.SourceRecords.Add(record);
        await db.SaveChangesAsync();

        async Task<NormalizationResultDto> Normalize()
        {
            await using var scope = provider.CreateAsyncScope();
            return await scope.ServiceProvider.GetRequiredService<INormalizationService>()
                .NormalizeAsync(record, CancellationToken.None);
        }

        if (failure != null)
        {
            var failed = await Normalize();
            Assert.True(failure.Triggered);
            Assert.Equal(NormalizationStatus.Failed, failed.Status);
            Assert.Empty(failed.Persisted);
            await using var transaction = await db.Database.BeginTransactionAsync();
            Assert.Empty(await SnapshotReader.LoadAsync(db, record.Id, CancellationToken.None));
            return;
        }

        var results = await Task.WhenAll(Normalize(), Normalize());
        Assert.Single(results.Where(x => x.Status == NormalizationStatus.Committed));
        Assert.Single(results.Where(x => x.AlreadyNormalized));
        Assert.True((await Normalize()).AlreadyNormalized);
        Assert.Equal(5, await db.VulnerabilityCvssMetrics.CountAsync(x => x.SourceRecordId == record.Id));
        Assert.Equal(2, await db.VulnerabilityReferences.CountAsync(x => x.SourceRecordId == record.Id &&
            x.UrlDigest.Length == 32));
        Assert.Equal(1, await db.VulnerabilityCpeMatches.CountAsync(x =>
            x.ConfigurationNode.Configuration.SourceRecordId == record.Id &&
            x.ConfigurationNode.ParentNodeId != null && x.Vulnerable == false));
    }
}
