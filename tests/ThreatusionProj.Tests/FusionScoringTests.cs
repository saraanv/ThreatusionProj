using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using ThreatusionProj.Application.Fusion;
using static ThreatusionProj.Tests.FusionPreparationTests;
using static ThreatusionProj.Application.Fusion.FusionPolicyCatalog;

namespace ThreatusionProj.Tests;

public sealed class FusionScoringTests
{
    private static EvidenceCandidate Severity(decimal score = 9, long id = 1)
    {
        return Nvd(id, 5, new Metric("", "3.1", "Primary", "alpha", score, "HIGH", "synthetic"));
    }

    private static PreparedFeatures Prepare(params EvidenceCandidate[] rows)
    {
        return FusionPreparer.Prepare(new FusionInput(new FusionRequest(Cve, Now, FusionMode.Observed),
            [.. rows]), new(), default);
    }

    private static FusionScoringResult Run(params EvidenceCandidate[] rows)
    {
        return FusionScoringEngine.Score(Prepare(rows), Pilot);
    }

    private static string Json(object value)
    {
        return JsonSerializer.Serialize(value, new JsonSerializerOptions
        {
            Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) }
        });
    }

    [Theory]
    [InlineData(0, 0, 0)]
    [InlineData(10, 100, 10000)]
    [InlineData(9, 60, 7400)]
    [InlineData(10, 0, 4667)]
    [InlineData(0, 100, 5333)]
    public void Mathematics(int severity, int percent, int hundredths)
    {
        var r = Run(Severity(severity), Epss(score: percent / 100m));
        Assert.Equal(10m * severity, r.CvssBaseline.Score);
        Assert.Equal((decimal)percent, r.EpssBaseline.Score);
        Assert.Equal(hundredths / 100m, r.Weighted.Score);
        Assert.Equal(r.Weighted.Score, r.PriorityScore);
        Assert.Equal(0.75m, r.Weighted.Denominator);
        Assert.Equal(0.35m, r.Contributions[0].Weight);
        Assert.Equal(0.40m, r.Contributions[1].Weight);
        Assert.Equal(1, r.Contributions[0].SourceRecordId);
        Assert.Equal(22, r.Contributions[1].RowId);
        Assert.Equal(QualityLabel.Supported, r.Quality.Label);
    }

    [Fact]
    public void MidpointAndResidual()
    {
        Assert.Equal(0m, Run(Severity(0), Epss(score: 0.00009375m)).PriorityScore);
        Assert.Equal(0.02m, Run(Severity(0), Epss(score: 0.00028125m)).PriorityScore);
        Assert.Equal(0m, Run(Epss(score: 0.00005m)).EpssBaseline.Score);
        var r = Run(Severity(1), Epss(score: 0.000125m));
        Assert.Equal(-0.01m, r.RoundingDifference);
        Assert.Equal(r.PriorityScore, r.Contributions.Sum(x => x.DisplayPoints) + r.RoundingDifference);
        Assert.Equal(r.Weighted.Numerator, r.Contributions.Sum(x => x.Numerator));
    }

    [Fact]
    public void GridProperties()
    {
        var previous = new decimal[11];
        for (int c = 0; c <= 10; c++)
        {
            decimal last = 0;
            for (int e = 0; e <= 10; e++)
            {
                var f = Prepare(Severity(c), Epss(score: e / 10m));
                var r = FusionScoringEngine.Score(f, Pilot);
                var score = r.PriorityScore!.Value;
                Assert.InRange(score, Math.Max(last, previous[e]), 100m);
                Assert.Equal(score, FusionScoringEngine.Score(f, Scaled).PriorityScore);
                Assert.Equal(5m * (c + e), FusionScoringEngine.Score(f, Equal).PriorityScore);
                previous[e] = last = score;
            }
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    public void Decisions(int mask)
    {
        var rows = new[] { Severity(), Epss(), Kev() };
        var r = Run(rows.Where((_, i) => (mask & (1 << i)) != 0).ToArray());
        var both = (mask & 3) == 3;
        var listed = mask >= 4;
        Assert.Equal(listed ? PriorityTier.Urgent : both ? PriorityTier.Standard : PriorityTier.Insufficient, r.Tier);
        Assert.Equal(both ? QualityLabel.Supported : listed ? QualityLabel.Review : QualityLabel.Insufficient, r.Quality.Label);
        Assert.Equal(both ? 74m : (decimal?)null, r.PriorityScore);
        Assert.Equal((mask & 1) == 1, r.CvssBaseline.Score.HasValue);
        Assert.Equal((mask & 2) == 2, r.EpssBaseline.Score.HasValue);
        Assert.All(r.Contributions, x => Assert.Equal(both, x.Points.HasValue));
        var disabled = FusionScoringEngine.Score(r.Features, WithoutOverride);
        Assert.Equal(r.PriorityScore, disabled.PriorityScore);
        Assert.Equal(r.Features.ListedByCutoff, disabled.Features.ListedByCutoff);
        Assert.Equal(both ? PriorityTier.Standard : PriorityTier.Insufficient, disabled.Tier);
        Assert.Equal(Json(r.Quality), Json(disabled.Quality));
        Assert.Equal(both, r.ExperimentalKevWeighted.Result.Score.HasValue);
        Assert.All(r.ExperimentalKevWeighted.Contributions, x => Assert.Equal(both, x.Points.HasValue));
        Assert.Equal(Json(r.ExperimentalKevWeighted), Json(disabled.ExperimentalKevWeighted));
    }

    [Fact]
    public void BlockedRepresentatives()
    {
        var stale = Run(Severity(), Epss(age: 8));
        Assert.NotNull(stale.Features.Epss);
        Assert.Null(stale.EpssBaseline.Score);
        Assert.Contains(stale.Reasons, x => x.Code == "StaleEvidence");
        var conflict = Run(Severity(), Severity(4, 5), Epss(), Epss(6, 0.1m));
        Assert.NotNull(conflict.Features.Cvss);
        Assert.NotNull(conflict.Features.Epss);
        Assert.Null(conflict.CvssBaseline.Score);
        Assert.Null(conflict.EpssBaseline.Score);
        Assert.Equal(QualityLabel.Insufficient, conflict.Quality.Label);
        Assert.Equal(4, conflict.Quality.Conflicts.Length);
    }

    [Fact]
    public void ListingAndReview()
    {
        var disputed = Run(Severity(), Epss(), Kev(), Kev(4, "2026-02-01"));
        Assert.Equal(PriorityTier.Urgent, disputed.Tier);
        Assert.Null(disputed.Features.ListingDate);
        Assert.Equal(QualityLabel.Review, disputed.Quality.Label);
        Assert.Equal(74m, disputed.PriorityScore);
        var bad = Run(Severity(), Epss(), Kev() with { PayloadHash = new string('A', 64) });
        Assert.Equal(PriorityTier.Standard, bad.Tier);
        Assert.Equal(QualityLabel.Review, bad.Quality.Label);
        Assert.Equal(3, Assert.Single(bad.Quality.IntegrityIssues));
        Assert.Equal(PriorityTier.Insufficient, Run(Kev(date: "2027-01-01")).Tier);
        Assert.Equal(QualityLabel.Review, Run(Severity(), Epss(), Kev() with { RetrievedAtUtc = Now.AddDays(-91) }).Quality.Label);
        var old = Severity();
        old = Row(1, "NVD", old.PayloadJson.Replace("2026-06-05", "2026-01-05")) with
        {
            RetrievedAtUtc = Now.AddDays(-91), Metrics = old.Metrics
        };
        Assert.Equal(QualityLabel.Review, Run(old, Epss()).Quality.Label);
        Assert.Equal(QualityLabel.Supported, Run(Severity(), Epss(), Epss(5, 0.1m, 2)).Quality.Label);
    }

    private static PreparedFeatures Historical()
    {
        return FusionPreparer.Prepare(new FusionInput(new FusionRequest(Cve, Now, FusionMode.Reconstruction),
            [Severity(), Epss(), Kev() with { RetrievedAtUtc = Now.AddSeconds(1) }]), new(), default);
    }

    [Fact]
    public void HistoricalAndUnknownReasons()
    {
        var r = FusionScoringEngine.Score(Historical(), Pilot);
        Assert.Equal(QualityLabel.Review, r.Quality.Label);
        Assert.NotEmpty(r.Quality.Limitations);
        Assert.Equal(PriorityTier.Standard, r.Tier);
        Assert.Equal(2, r.Features.Candidates.Length);
        var f = Prepare(Severity(), Epss());
        var changed = f with { Candidates = [f.Candidates[0] with { Reasons = ["NewCode"] }, f.Candidates[1]] };
        Assert.Equal(QualityLabel.Review, FusionScoringEngine.Score(changed, Pilot).Quality.Label);
    }

    [Fact]
    public void InvalidPolicies()
    {
        FusionScoringPolicy[] invalid =
        [
            Pilot with { PolicyVersion = " " }, Pilot with { EngineVersion = "" }, Pilot with { SchemaVersion = 2 },
            Pilot with { OperationalModel = "other" }, Pilot with { CvssWeight = -1 }, Pilot with { EpssWeight = 0 },
            Pilot with { CvssWeight = 0, EpssWeight = 0 }, Pilot with { CvssWeight = decimal.MaxValue },
            Pilot with { RequiredCoverage = 1 }, Pilot with { Rounding = MidpointRounding.AwayFromZero },
            Pilot with { QualityRules = "other" }, Pilot with { Freshness = new(-1) },
            Pilot with { Freshness = new(7, 3651) }, Pilot with { CvssWeight = 0.351m },
            Pilot with { KevOverride = false }, Pilot with { Experimental = false }
        ];
        Assert.All(invalid, x => Assert.Throws<ArgumentException>(() => Validate(x)));
        Assert.Same(Pilot, Validate(Pilot with { CvssWeight = 0.3500m }));
    }

    [Fact]
    public void InvalidContracts()
    {
        var f = Prepare(Severity(), Epss(), Kev());
        PreparedFeatures[] invalid =
        [
            f with { C = -1 }, f with { E = 2 }, f with { ContinuousCoverage = 1 },
            f with { Policy = new(6) }, f with { ListedByCutoff = null },
            f with { Providers = [f.Providers[0] with { RepresentativeId = 99 }, .. f.Providers.Skip(1)] },
            f with { Providers = [f.Providers[0] with { Eligible = false }, .. f.Providers.Skip(1)] },
            f with { Candidates = [.. f.Candidates.Take(2), f.Candidates[2] with { Integrity = Integrity.Mismatch }] },
            f with { Candidates = [.. f.Candidates.Take(2), f.Candidates[2] with { RetrievedAtUtc = Now.AddDays(1) }] },
            f with { Candidates = [f.Candidates[0] with { ExternalId = "bad" }, .. f.Candidates.Skip(1)] },
            Prepare() with { ListedByCutoff = true }
        ];
        Assert.All(invalid, x => Assert.Throws<ArgumentException>(() => FusionScoringEngine.Score(x, Pilot)));
        Assert.Throws<OperationCanceledException>(() => FusionScoringEngine.Score(f, Pilot, new CancellationToken(true)));
    }

    [Fact]
    public void ExperimentalComparison()
    {
        var listed = Run(Severity(), Epss(), Kev());
        var unknown = Run(Severity(), Epss());
        var a = listed.ExperimentalKevWeighted;
        var b = unknown.ExperimentalKevWeighted;
        Assert.Equal(80.50m, a.Result.Score);
        Assert.Equal(80.50m, a.Result.Numerator);
        Assert.Equal(1m, a.Result.Denominator);
        Assert.Equal(74m, b.Result.Score);
        Assert.Equal(0.75m, b.Result.Denominator);
        Assert.Equal(2, b.Contributions.Length);
        Assert.Equal(74m, listed.PriorityScore);
        Assert.Equal(listed.Operational, unknown.Operational);
        Assert.Equal(2, listed.Contributions.Length);
        var k = a.Contributions.Single(x => x.Signal == "K");
        Assert.Equal(25m, k.Points);
        Assert.Equal(3, k.SourceRecordId);
        Assert.Equal("$.cveID", k.Path);
        Assert.Equal(25m, Run(Severity(0), Epss(score: 0), Kev()).ExperimentalKevWeighted.Result.Score);
        Assert.Equal(0m, Run(Severity(0), Epss(score: 0)).ExperimentalKevWeighted.Result.Score);
        Assert.Equal(25m, Run(Severity(0), Epss(score: 0.000125m), Kev()).ExperimentalKevWeighted.Result.Score);
        var residual = Run(Severity(1), Epss(score: 0.000125m)).ExperimentalKevWeighted;
        Assert.Equal(-0.01m, residual.RoundingDifference);
        Assert.Equal(residual.Result.Score, residual.Contributions.Sum(x => x.DisplayPoints) + residual.RoundingDifference);
        var equal = FusionScoringEngine.Score(listed.Features, Equal);
        Assert.Equal(75m, equal.PriorityScore);
        Assert.Equal(a.Result, equal.ExperimentalKevWeighted.Result);
        Assert.Throws<ArgumentException>(() => Validate(Pilot with { Comparison = Pilot.Comparison with { KevWeight = 0 } }));
        Assert.Throws<ArgumentException>(() => Validate(Pilot with { QualityRules = "actionable-review-v1" }));
    }

    [Fact]
    public void ListingTrustAndDisputes()
    {
        foreach (var row in new[] { Kev() with { PayloadHash = null }, Kev(date: "2027-01-01") })
        {
            var result = Run(Severity(), Epss(), row);
            Assert.Equal(74m, result.ExperimentalKevWeighted.Result.Score);
            Assert.Equal(QualityLabel.Review, result.Quality.Label);
            Assert.Equal(PriorityTier.Standard, result.Tier);
        }
        var dispute = Run(Severity(), Epss(), Kev(), Kev(4, "2026-02-01"));
        var disabled = FusionScoringEngine.Score(dispute.Features, WithoutOverride);
        Assert.Equal(Json(dispute.Quality), Json(disabled.Quality));
        Assert.Equal(80.50m, disabled.ExperimentalKevWeighted.Result.Score);
        Assert.Equal(QualityLabel.Review, disabled.Quality.Label);
        Assert.Equal(PriorityTier.Standard, disabled.Tier);
    }

    [Fact]
    public void ExactQueueOrdering()
    {
        var higher = Run(Severity(), Epss(score: 0.600001m));
        var lower = Run(Severity(), Epss());
        Assert.Equal(higher.PriorityScore, lower.PriorityScore);
        Assert.True(OperationalQueue.Compare(higher, lower) < 0);
        Assert.Equal(0, OperationalQueue.Compare(lower, FusionScoringEngine.Score(lower.Features, Scaled)));
        var urgent = Run(Kev());
        var scored = Run(Severity(0), Epss(score: 0), Kev());
        var missing = Run();
        var queue = new[] { lower, missing, urgent, higher, scored };
        Array.Sort(queue, OperationalQueue.Compare);
        Assert.Equal(new[] { scored, urgent, higher, lower, missing }, queue);
    }

    [Fact]
    public void OrdinalTieBreaks()
    {
        FusionScoringResult Other(string cve, bool scored)
        {
            var rows = scored ? new[] { Severity(), Epss() } : [];
            var records = rows.Select(x => Row(x.RecordId, x.Code, x.PayloadJson.Replace(Cve, cve))
                with { ExternalId = cve });
            var request = new FusionRequest(cve, Now, FusionMode.Reconstruction);
            return FusionScoringEngine.Score(FusionPreparer.Prepare(new FusionInput(request, [.. records]),
                new(), default), Pilot);
        }
        foreach (var scored in new[] { true, false })
            Assert.True(OperationalQueue.Compare(Other("CVE-2021-10000", scored), Other("CVE-2021-9999", scored)) < 0);
    }

    [Fact]
    public void Determinism()
    {
        var f = Prepare(Severity(), Epss(), Kev());
        var before = Json(f);
        var expected = Json(FusionScoringEngine.Score(f, Pilot));
        var original = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("fa-IR");
            var r = FusionScoringEngine.Score(f with { Candidates = [.. f.Candidates.Reverse()] }, Pilot);
            Assert.Equal(expected, Json(r));
            Assert.Equal(expected, Json(FusionScoringEngine.Score(f, Pilot)));
            Assert.Equal(new[] { "C", "E" }, r.Contributions.Select(x => x.Signal));
            Assert.Equal(r.Reasons.Select(x => x.Code).Order(StringComparer.Ordinal), r.Reasons.Select(x => x.Code));
            Assert.Equal(before, Json(f));
        }
        finally
        {
            CultureInfo.CurrentCulture = original;
        }
    }
}
