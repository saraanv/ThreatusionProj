using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application.Normalization;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;
using ThreatusionProj.Infrastructure.Normalization;

namespace ThreatusionProj.Tests;

public class NormalizationServiceTests
{
    private readonly LocalNormalizationRepository _repository = new();

    private Task<NormalizationResultDto> Run(SourceRecord record, CancellationToken token = default)
    {
        return new NormalizationService([new NvdNormalizationParser(), new CisaKevNormalizationParser()],
            _repository).NormalizeAsync(record, token);
    }

    private static SourceRecord Record(long id = 1, string json = NormalizationParserTests.Fixture)
    {
        return new SourceRecord
        {
            Id = id, ThreatSource = new ThreatSource { Code = "NVD" }, ExternalRecordId = "CVE-2025-1234",
            PayloadJson = json, PayloadHash = "original"
        };
    }

    [Fact]
    public async Task ReplaysAndHistoricalIsolation()
    {
        var record = Record();
        var first = await Run(record);
        Assert.Equal(NormalizationStatus.Committed, first.Status);
        Assert.Equal(13, first.Persisted.Count);
        Assert.Null(record.VulnerabilityId);
        Assert.Equal("original", record.PayloadHash);
        Assert.Equal(NormalizationParserTests.Fixture, record.PayloadJson);
        var replay = await Run(record);
        Assert.True(replay.AlreadyNormalized);
        Assert.Empty(replay.Persisted);
        Assert.Equal(NormalizationStatus.Committed, (await Run(Record(2))).Status);
        Assert.Equal(NormalizationStatus.Conflict, (await Run(Record(1, "{}"))).Status);
    }

    [Fact]
    public async Task ConcurrentServiceCalls()
    {
        var results = await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => Task.Run(() => Run(Record()))));
        Assert.Single(results.Where(x => x.Status == NormalizationStatus.Committed));
        Assert.Equal(4, results.Count(x => x.AlreadyNormalized));
    }

    [Fact]
    public async Task EmptyAndUnsupported()
    {
        var record = Record(1, "{}");
        Assert.Equal(NormalizationStatus.NoData, (await Run(record)).Status);
        Assert.Equal(NormalizationStatus.NoData, (await Run(record)).Status);
        record.ThreatSource.Code = "OTHER";
        Assert.Equal(NormalizationStatus.UnsupportedProvider, (await Run(record)).Status);
    }

    [Theory]
    [InlineData("{private")]
    [InlineData("[]")]
    [InlineData("{\"metrics\":{},\"metrics\":{}}")]
    public async Task InvalidEvidence(string json)
    {
        var result = await Run(Record(1, json));
        Assert.Equal(NormalizationStatus.Failed, result.Status);
        Assert.DoesNotContain("private", result.Error);
        Assert.Empty(result.Persisted);
    }

    [Fact]
    public async Task FailureAndCancellation()
    {
        _repository.Fail = true;
        var result = await Run(Record());
        Assert.NotEmpty(result.Extracted);
        Assert.Empty(result.Persisted);
        Assert.DoesNotContain("private", result.Error);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Run(Record(), new CancellationToken(true)));
    }

    [Fact]
    public async Task RecoverableErrors()
    {
        var result = await Run(Record(1, """
        {"lastModified":"yesterday","metrics":{"cvssMetricV5":[],"cvssMetricV31":[{"cvssData":{"baseScore":10.01,"impactScore":1.234}}]},
         "configurations":[{"nodes":[{"cpeMatch":[{"criteria":"invalid"}]}]}]}
        """));
        Assert.Equal(5, result.Warnings.Count);
        Assert.Equal(1, result.Persisted[nameof(VulnerabilityCpeMatch)]);
    }

    [Fact]
    public void PartialRowsAndDigestConflicts()
    {
        using var db = new ThreatFusionDbContext(new DbContextOptionsBuilder<ThreatFusionDbContext>()
            .UseNpgsql("Host=127.0.0.1;Port=1;Database=offline").Options);
        var rows = new NvdNormalizationParser().Parse(Record()).Rows;
        Assert.Equal(NormalizationStatus.Conflict, NormalizationRepository.Compare(db, rows, [rows[0]]));
        var stored = new VulnerabilityReference { Url = "different", UrlDigest = "900150983cd24fb0d6963f7d28e17f72" };
        Assert.Equal(NormalizationStatus.DigestCollision, NormalizationRepository.Compare(db,
            [new VulnerabilityReference { Url = "abc" }], [stored]));
        Assert.Equal(NormalizationStatus.AlreadyNormalized, NormalizationRepository.Compare(db,
            [new VulnerabilityCvssMetric { BaseScore = 4m }], [new VulnerabilityCvssMetric { BaseScore = 4.00m }]));
    }
}
