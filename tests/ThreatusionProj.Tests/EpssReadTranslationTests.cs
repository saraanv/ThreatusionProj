using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application.Features.Epss.Queries;
using ThreatusionProj.Data;
using ThreatusionProj.Infrastructure.Repositories;

namespace ThreatusionProj.Tests;

public sealed class EpssReadTranslationTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void NpgsqlProjectsBoundedReads(bool latestPerDate)
    {
        using var db = new ThreatFusionDbContext(new DbContextOptionsBuilder<ThreatFusionDbContext>()
            .UseNpgsql("Host=127.0.0.1;Port=1;Database=offline").Options);
        var repo = new EpssReadRepository(db);
        var filter = new GetEpssHistoryQuery
        {
            CveId = "CVE-2025-1234", FromDate = new DateOnly(2025, 1, 1),
            ToDate = new DateOnly(2025, 1, 3), LatestPerDate = latestPerDate,
            PageNumber = 2, PageSize = 10
        };
        var history = repo.History(filter).ToQueryString();
        var latest = repo.Latest(filter.CveId).ToQueryString();
        var evidence = repo.Evidence(30).ToQueryString();
        foreach (var sql in new[] { history, latest, evidence })
        {
            Assert.Contains("EPSS", sql);
            Assert.Contains("ORDER BY", sql);
            Assert.Contains("LIMIT", sql);
            Assert.DoesNotContain("PayloadJson", sql);
            Assert.DoesNotContain("Vulnerabilities", sql);
        }
        Assert.Contains("OFFSET", history);
        Assert.Contains(">=", history);
        Assert.Contains("<=", history);
        Assert.Equal(latestPerDate ? 3 : 2, history.Split("LIMIT").Length - 1);
        // A NULL projection can carry the DTO alias without reading the stored column.
        Assert.DoesNotContain(".\"PayloadHash\"", history);
        Assert.DoesNotContain(".\"PayloadHash\"", latest);
        Assert.Contains(".\"PayloadHash\"", evidence);
    }
}
