using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using ThreatusionProj.Application.Fusion;
using static ThreatusionProj.Tests.FusionPreparationTests;
using static ThreatusionProj.Application.Fusion.FusionPolicyCatalog;
using static ThreatusionProj.Application.Fusion.FusionExplanationBuilder;

namespace ThreatusionProj.Tests;

public sealed class FusionExplanationTests
{
    private static Metric Base(decimal score, string source = "alpha", string version = "3.1")
    {
        return new Metric("", version, "Primary", source, score, "HIGH", "synthetic");
    }

    private static EvidenceCandidate N(decimal score = 9)
    {
        return Nvd(1, 5, Base(score));
    }

    private static PreparedFeatures Prepare(params EvidenceCandidate[] rows)
    {
        return FusionPreparer.Prepare(new FusionInput(new FusionRequest(Cve, Now, FusionMode.Observed),
            [.. rows]), new(), default);
    }

    private static FusionExplanation Explain(params EvidenceCandidate[] rows)
    {
        return Build(FusionScoringEngine.Score(Prepare(rows), Pilot));
    }

    private static string Json(object value)
    {
        return JsonSerializer.Serialize(value, new JsonSerializerOptions
        {
            Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) }
        });
    }

    private static FusionExplanation Fixture(int number)
    {
        var n = N();
        var e = Epss();
        var k = Kev();
        return number switch
        {
            1 => Explain(n, e, k),
            2 => Explain(n, e),
            3 => Explain(n),
            4 => Explain(e),
            5 => Explain(k),
            6 => Build(FusionScoringEngine.Score(Prepare(k), WithoutOverride)),
            7 => Explain(N(0), Epss(score: 0)),
            8 => Explain(n, e, Epss(4, 0.3m)),
            9 => Explain(Nvd(1, 5, Base(9), Base(5, "beta")), e),
            10 => Explain(n, e, k, Kev(4, "2026-02-01")),
            11 => Explain(n, e, k with { PayloadHash = new string('A', 64) }),
            12 => Explain(n, Epss(age: 8)),
            13 => Explain(N(10), Epss(score: 0.001m), k),
            14 => Build(FusionScoringEngine.Score(FusionPreparer.Prepare(new FusionInput(
                new FusionRequest(Cve, Now, FusionMode.Reconstruction),
                [n, e, k with { RetrievedAtUtc = Now.AddDays(1) }]), new(), default), Pilot)),
            15 => Build(FusionScoringEngine.Score(Prepare(n, e, k), WithoutOverride)),
            16 => Build(FusionScoringEngine.Score(Prepare(n, e, k), Equal)),
            _ => throw new ArgumentOutOfRangeException(nameof(number))
        };
    }

    [Theory]
    [InlineData(1, PriorityTier.Urgent, QualityLabel.Supported)]
    [InlineData(2, PriorityTier.Standard, QualityLabel.Supported)]
    [InlineData(3, PriorityTier.Insufficient, QualityLabel.Insufficient)]
    [InlineData(4, PriorityTier.Insufficient, QualityLabel.Insufficient)]
    [InlineData(5, PriorityTier.Urgent, QualityLabel.Review)]
    [InlineData(6, PriorityTier.Insufficient, QualityLabel.Review)]
    [InlineData(7, PriorityTier.Standard, QualityLabel.Supported)]
    [InlineData(8, PriorityTier.Insufficient, QualityLabel.Insufficient)]
    [InlineData(9, PriorityTier.Insufficient, QualityLabel.Insufficient)]
    [InlineData(10, PriorityTier.Urgent, QualityLabel.Review)]
    [InlineData(11, PriorityTier.Standard, QualityLabel.Review)]
    [InlineData(12, PriorityTier.Insufficient, QualityLabel.Insufficient)]
    [InlineData(13, PriorityTier.Urgent, QualityLabel.Supported)]
    [InlineData(14, PriorityTier.Standard, QualityLabel.Review)]
    [InlineData(15, PriorityTier.Standard, QualityLabel.Supported)]
    [InlineData(16, PriorityTier.Urgent, QualityLabel.Supported)]
    public void DecisionsAndTrace(int number, PriorityTier tier, QualityLabel quality)
    {
        var x = Fixture(number);
        var r = x.Decision;
        Assert.Equal(tier, r.Tier);
        Assert.Equal(quality, r.Quality.Label);
        Assert.Equal(r.Features.Candidates.Length, x.Trace.Length);
        Assert.Equal(3, x.Features.Length);
        foreach (var item in r.Features.Candidates)
        {
            var trace = x.Trace.Single(t => t.RecordId == item.RecordId);
            Assert.Equal(item.Disposition, trace.Disposition);
            Assert.All(trace.IssueIds, id => Assert.Contains(x.Issues, i => i.Id == id));
        }
        foreach (var t in r.Contributions.Concat(r.ExperimentalKevWeighted.Contributions).Where(t => t.Points != null))
            Assert.Contains(x.Trace, a => a.RecordId == t.SourceRecordId);
        if (r.PriorityRule.SourceRecordId != null)
            Assert.Contains(x.Trace, a => a.RecordId == r.PriorityRule.SourceRecordId && a.Rules.Contains(r.PriorityRule.Code));
        Assert.DoesNotContain("PayloadJson", Json(x));
        Assert.DoesNotContain("safe", x.Summary, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("never exploited", x.Summary, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("superior", x.Summary, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ExactResults()
    {
        var a = Fixture(1);
        var b = Fixture(2);
        Assert.Equal(74m, a.Decision.PriorityScore);
        Assert.Equal(74m, b.Decision.PriorityScore);
        Assert.Equal(55.5m, a.Decision.Operational.Numerator);
        Assert.Equal(0.75m, a.Decision.Operational.Denominator);
        Assert.Equal(80.5m, a.Decision.ExperimentalKevWeighted.Result.Score);
        Assert.Equal(3, a.Decision.ExperimentalKevWeighted.Contributions[2].SourceRecordId);
        Assert.Equal(74m, b.Decision.ExperimentalKevWeighted.Result.Score);
        Assert.Null(Fixture(5).Decision.ExperimentalKevWeighted.Result.Score);
        Assert.Equal(75m, Fixture(16).Decision.PriorityScore);
        Assert.Contains("0.5 for C", Fixture(16).Numerical);
        Assert.Contains("74.00", a.Numerical);
        Assert.Contains("Zero is a calculated result", Fixture(7).Numerical);
        Assert.Equal(0m, Explain(N(0), Epss(score: 0.00009375m)).Decision.PriorityScore);
        Assert.Equal(-0.01m, Explain(N(1), Epss(score: 0.000125m)).Decision.RoundingDifference);
    }

    [Fact]
    public void IncompleteListingCases()
    {
        Assert.Contains("same urgent review obligation", Fixture(5).Priority);
        Assert.Contains("disabled", Fixture(6).Priority);
        var partial = Build(FusionScoringEngine.Score(Prepare(Kev(), Epss()), WithoutOverride));
        Assert.Equal(QualityLabel.Review, partial.Decision.Quality.Label);
        Assert.Equal(PriorityTier.Insufficient, partial.Decision.Tier);
        Assert.Null(Fixture(2).Decision.Features.ListedByCutoff);
        Assert.Null(Fixture(2).Features.Single(x => x.Provider == "CISA_KEV").RepresentativeId);
        Assert.Contains("unknown", Fixture(2).Summary);
        Assert.Contains("does not establish current membership", Fixture(1).Summary);
    }

    [Fact]
    public void ComparableGroups()
    {
        var blocked = Fixture(8);
        Assert.NotNull(blocked.Decision.Features.Epss);
        Assert.Null(blocked.Decision.Features.E);
        var metric = Assert.Single(Fixture(9).Issues.Where(x => x.Category == IssueKind.Comparable));
        Assert.Equal(2, metric.Participants.Select(x => x.Path).Distinct().Count());
        Assert.All(metric.Participants, x => Assert.Equal(1, x.RecordId));
        var disputed = Fixture(10);
        Assert.True(disputed.Decision.Features.ListedByCutoff);
        Assert.Null(disputed.Decision.Features.ListingDate);
        Assert.Equal(Resolution.PositiveRetained, Assert.Single(disputed.Issues).Resolution);
        var multiple = Explain(N(), Nvd(5, 5, Base(7)), Epss(), Epss(6, 0.4m), Epss(7, 0.5m, 2));
        var groups = multiple.Issues.Where(i => i.Category == IssueKind.Comparable).ToArray();
        Assert.Equal(2, groups.Length);
        Assert.Equal(new long[] { 1, 5 }, groups.Single(i => i.Provider == "NVD").Participants.Select(p => p.RecordId));
        Assert.Equal(new long[] { 2, 6 }, groups.Single(i => i.Provider == "EPSS").Participants.Select(p => p.RecordId));
        Assert.All(groups, i => Assert.Equal(Resolution.Blocking, i.Resolution));
    }

    [Fact]
    public void NeutralDifferences()
    {
        var x = Explain(Nvd(1, 5, Base(8), Base(3, version: "4.0")), Nvd(5, 3, Base(9)),
            Epss(), Epss(6, 0.2m, 2), Epss(7, 0.5m) with { RetrievedAtUtc = Now.AddHours(-1) });
        Assert.DoesNotContain(x.Issues, i => i.Category == IssueKind.Comparable);
        Assert.Equal(3, x.Trace.Count(t => t.Disposition == Disposition.Alternate));
        Assert.Equal(2, x.Decision.Features.Candidates[0].Metrics.Length);
        Assert.Empty(Fixture(13).Issues);
    }

    [Fact]
    public void SingleRecordProblems()
    {
        var n = N();
        var m = n.Metrics.Single();
        var e = Epss();
        var cases = new (EvidenceCandidate Row, string Code, IssueKind Kind)[]
        {
            (n with { Metrics = [m with { Value = m.Value with { BaseScore = 3 } }] }, "MetricMismatch", IssueKind.Representation),
            (n with { Snapshot = n.Snapshot! with { Modified = Now } }, "SnapshotMismatch", IssueKind.Representation),
            (e with { Epss = e.Epss! with { Score = 0 } }, "EpssMismatch", IssueKind.Representation),
            (e with { Epss = e.Epss! with { RecordId = 9 } }, "ChildIdentityMismatch", IssueKind.Identity),
            (e with { VulnerabilityId = 1, LinkedCve = "bad" }, "LinkMismatch", IssueKind.Identity),
            (e with { PayloadHash = null }, "HashMissing", IssueKind.Integrity),
            (e with { PayloadHash = "bad" }, "HashMalformed", IssueKind.Integrity),
            (Kev(date: "2027-01-01"), "InvalidChronology", IssueKind.Validity),
            (e with { Epss = null }, "MissingNormalization", IssueKind.Availability)
        };
        foreach (var test in cases)
        {
            var issue = Explain(test.Row).Issues.Single(i => i.Code == test.Code);
            Assert.Equal(test.Kind, issue.Category);
            Assert.Single(issue.Participants);
        }
        Assert.Contains(Fixture(11).Issues, x => x.Category == IssueKind.Integrity);
        Assert.Null(Fixture(12).Decision.Features.E);
        Assert.NotNull(Fixture(12).Decision.Features.Epss);
        Assert.Contains(Fixture(12).Guidance, g => g.Code == "Freshness");
    }

    [Fact]
    public void HistoricalScope()
    {
        var x = Fixture(14);
        Assert.Equal(3, x.Decision.Features.Limitations.Length);
        Assert.Equal(2, x.Trace.Length);
        Assert.DoesNotContain(x.Trace, t => t.RecordId == 3);
        Assert.Equal("day", x.Trace.Single(t => t.RecordId == 2).Precision);
        Assert.Contains("cannot prove", x.Temporal);
        Assert.Null(x.Decision.Features.Epss!.RowId);
        Assert.Equal(Json(Explain(N())), Json(Explain(N(), Kev() with { RetrievedAtUtc = Now.AddDays(1) })));
    }

    [Fact]
    public void RejectsBrokenReferences()
    {
        var r = Fixture(1).Decision;
        Assert.Throws<ArgumentException>(() => Build(r with { PriorityRule = new("VerifiedKevPriorityOverride", 44) }));
        Assert.Throws<ArgumentException>(() => Build(r with { Contributions =
            [r.Contributions[0] with { SourceRecordId = 22 }, r.Contributions[1]] }));
        Assert.Throws<ArgumentException>(() => Build(r with { Tier = PriorityTier.Standard }));
        Assert.Throws<ArgumentException>(() => Build(r with { Quality = r.Quality with { Label = QualityLabel.Insufficient } }));
        Assert.Throws<OperationCanceledException>(() => Build(r, new CancellationToken(true)));
    }

    [Fact]
    public void RepeatableAndForwardCompatible()
    {
        var f = Prepare(N(), Epss());
        var input = FusionScoringEngine.Score(f with
            { Candidates = [f.Candidates[0] with { Reasons = ["FutureCode"] }, f.Candidates[1]] }, Pilot);
        var before = Json(input);
        var x = Build(input);
        Assert.Contains(x.Issues, i => i.Code == "FutureCode" && i.Category == IssueKind.Unknown);
        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("fa-IR");
            Assert.Equal(Json(x), Json(Build(input)));
            Assert.Equal(Json(x), Json(Build(input with { Features = input.Features with
                { Candidates = [.. input.Features.Candidates.Reverse()] } })));
            Assert.Equal(before, Json(input));
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }
}
