using System.Collections.Immutable;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ThreatusionProj.Application.Fusion;

namespace ThreatusionProj.Tests;

public sealed class FusionPreparationTests
{
    internal const string Cve = "CVE-2021-44228";
    internal static readonly DateTimeOffset Now = new(2026, 6, 10, 12, 0, 0, TimeSpan.Zero);

    internal static EvidenceCandidate Row(long id, string code, string json)
    {
        return new EvidenceCandidate(id, code switch { "NVD" => 1, "EPSS" => 2, _ => 3 }, code, Cve,
            Now, json, Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(json))));
    }

    internal static EvidenceCandidate Epss(long id = 2, decimal score = 0.6m, int age = 1)
    {
        var date = DateOnly.FromDateTime(Now.UtcDateTime).AddDays(-age);
        var json = JsonSerializer.Serialize(new { cve = Cve, date, epss = score, percentile = 0.85m });
        return Row(id, "EPSS", json) with { Epss = new StoredEpss(id, id + 20, Cve, date, score, 0.85m) };
    }

    internal static EvidenceCandidate Kev(long id = 3, string date = "2026-01-01")
    {
        return Row(id, "CISA_KEV", JsonSerializer.Serialize(new
        {
            cveID = Cve, dateAdded = date, vendorProject = "Example", product = "Widget",
            knownRansomwareCampaignUse = "Unknown"
        }));
    }

    private static Metric Base(decimal score = 9, string version = "3.1", string type = "Primary",
        string source = "alpha")
    {
        return new Metric("", version, type, source, score, "HIGH", "synthetic");
    }

    internal static EvidenceCandidate Nvd(long id = 1, int day = 5, params Metric[] values)
    {
        var groups = values.GroupBy(x => x.Version == "2.0" ? "cvssMetricV2" :
            "cvssMetricV" + x.Version!.Replace(".", ""));
        var metrics = groups.ToDictionary(g => g.Key, g => g.Select(x => new
        {
            source = x.Contributor, type = x.Type,
            cvssData = new { version = x.Version, baseScore = x.BaseScore, baseSeverity = x.Severity, vectorString = x.Vector }
        }));
        var modified = new DateTimeOffset(2026, 6, day, 0, 0, 0, TimeSpan.Zero);
        var row = Row(id, "NVD", JsonSerializer.Serialize(new
        {
            id = Cve, published = "2025-01-01T00:00:00", lastModified = modified, metrics
        }));
        var rows = groups.SelectMany(g => g.Select((x, i) => x with
            { Path = $"$.metrics.{g.Key}[{i}]" })).Select((x, i) => new StoredMetric(id, i + 10, x));
        return row with { Metrics = [.. rows], Snapshot = new StoredSnapshot(id, 12, modified) };
    }

    private static PreparedFeatures Prepare(params EvidenceCandidate[] rows)
    {
        return Run(FusionMode.Observed, rows);
    }

    private static PreparedFeatures Run(FusionMode mode, params EvidenceCandidate[] rows)
    {
        return FusionPreparer.Prepare(new FusionInput(new FusionRequest(Cve, Now, mode), [.. rows]),
            new FreshnessPolicy(), CancellationToken.None);
    }

    private static string Serialize(PreparedFeatures output)
    {
        return JsonSerializer.Serialize(output, new JsonSerializerOptions
        {
            Converters = { new JsonStringEnumConverter() }
        });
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
    public void ProviderCombinations(int mask)
    {
        var inputs = new[] { Nvd(1, 5, Base()), Epss(), Kev() };
        var result = Prepare(inputs.Where((_, i) => (mask & (1 << i)) != 0).ToArray());
        Assert.Equal((mask & 1) != 0 ? 0.9m : (decimal?)null, result.C);
        Assert.Equal((mask & 2) != 0 ? 0.6m : (decimal?)null, result.E);
        Assert.Equal((mask & 4) != 0 ? true : (bool?)null, result.ListedByCutoff);
        Assert.Equal((mask & 4) != 0 ? Availability.Valid : Availability.Unknown, result.Providers[2].State);
        Assert.Equal((mask & 1) + ((mask >> 1) & 1), result.ContinuousCoverage);
        Assert.Equal(result.Candidates.Length, result.Providers.Count(x => x.Eligible));
        Assert.All(result.Candidates, x =>
        {
            Assert.Equal(Disposition.Selected, x.Disposition);
            Assert.Equal(Integrity.Valid, x.Integrity);
            Assert.Equal(x.PayloadHash, x.ComputedHash);
        });
    }

    [Fact]
    public void IdentityAndVisibilityDependOnMode()
    {
        var wrong = Epss() with { VulnerabilityId = 7, LinkedCve = "CVE-2025-0001" };
        var deleted = Nvd(1, 5, Base()) with { Deleted = true };
        var current = Prepare(deleted, wrong, Kev());
        Assert.Equal(0, current.ContinuousCoverage);
        Assert.True(current.ListedByCutoff);
        Assert.Contains("LinkMismatch", current.Candidates[1].Reasons);
        var past = Run(FusionMode.Reconstruction, wrong, deleted);
        Assert.Equal(2, past.ContinuousCoverage);
        Assert.Null(past.Cvss!.RowId);
        Assert.Null(past.Epss!.RowId);
        Assert.Contains("MutableStateIgnored", past.Limitations);
    }

    [Fact]
    public void RejectsWrongProviderAndOwnership()
    {
        var row = Epss();
        Assert.Contains("ProviderMismatch", Prepare(row with { Code = "other" }).Candidates.Single().Reasons);
        Assert.Contains("ExternalIdentityMismatch", Prepare(row with { ExternalId = "bad" }).Candidates.Single().Reasons);
        Assert.Contains("RawIdentityMismatch", Prepare(Row(2, "EPSS", row.PayloadJson.Replace(Cve, "CVE-2025-1234")))
            .Candidates.Single().Reasons);
        Assert.Null(Prepare(row with { Epss = row.Epss! with { RecordId = 4 } }).E);
        Assert.Null(Prepare(row with { Epss = row.Epss! with { CveId = "wrong" } }).E);
    }

    [Theory]
    [InlineData(null, Integrity.Missing)]
    [InlineData("", Integrity.Missing)]
    [InlineData("bad", Integrity.Malformed)]
    [InlineData("lower", Integrity.Malformed)]
    [InlineData("change", Integrity.Mismatch)]
    public void IntegrityFailureStopsUse(string? value, Integrity expected)
    {
        var row = Epss();
        row = value switch
        {
            "lower" => row with { PayloadHash = row.PayloadHash!.ToLowerInvariant() },
            "change" => row with { PayloadJson = " " + row.PayloadJson },
            _ => row with { PayloadHash = value }
        };
        var result = Prepare(row);
        Assert.Null(result.E);
        Assert.Equal(expected, result.Candidates.Single().Integrity);
    }

    [Theory]
    [InlineData("{", "InvalidJson")]
    [InlineData("[]", "UnsupportedSchema")]
    [InlineData("{}", "UnsupportedSchema")]
    [InlineData("{\"id\":\"CVE-2021-44228\"}", "MissingOrInvalidChronology")]
    [InlineData("{\"id\":1,\"id\":2}", "UnsupportedSchema")]
    [InlineData("{\"id\":\"CVE-2021-44228\",\"published\":\"2026-06-02T00:00:00\",\"lastModified\":\"2026-06-01T00:00:00\"}", "InvalidChronology")]
    public void InvalidPayloads(string json, string reason)
    {
        var item = Prepare(Row(1, "NVD", json)).Candidates.Single();
        Assert.Equal(Disposition.Excluded, item.Disposition);
        Assert.Contains(reason, item.Reasons);
    }

    [Fact]
    public void CutoffBeforeCountsAndChronology()
    {
        var retained = Epss() with { RetrievedAtUtc = Now.AddTicks(9) };
        var later = Epss(4, 0.9m) with { RetrievedAtUtc = Now.AddTicks(10) };
        Assert.Equal(Serialize(Prepare(retained)), Serialize(Prepare(retained, later)));
        Assert.Equal(Now, Prepare(retained).Candidates.Single().RetrievedAtUtc);
        var future = Prepare(Epss(age: -1), Nvd(1, 11, Base()), Kev(date: "2026-06-11"));
        Assert.All(future.Candidates, x => Assert.Contains("InvalidChronology", x.Reasons));
        Assert.Equal(0, future.ContinuousCoverage);
        Assert.Null(future.ListedByCutoff);
    }

    [Fact]
    public void EffectiveOrderThenRetrievalThenId()
    {
        var newer = Nvd(1, 7, Base(3)) with { RetrievedAtUtc = Now.AddDays(-1) };
        var old = Nvd(5, 6, Base(8));
        var earlier = Epss(7, 0.1m) with { RetrievedAtUtc = Now.AddHours(-1) };
        var result = Prepare(old, newer, Epss(8, 0.3m, 2), earlier, Epss(), Epss(4));
        Assert.Equal(0.3m, result.C);
        Assert.Equal(0.6m, result.E);
        Assert.Equal(4, result.Providers[1].RepresentativeId);
        Assert.Null(result.Candidates.Single(x => x.RecordId == 4).EffectiveAtUtc);
        Assert.Equal(new DateOnly(2026, 6, 9), result.ScoreDate);
        Assert.Null(Prepare(old, Nvd(1, 8)).C);
        Assert.Null(Prepare(earlier, Epss(9, 2m)).E);
    }

    [Fact]
    public void TiedConflictsKeepAllCandidates()
    {
        var result = Prepare(Nvd(1, 5, Base()), Nvd(4, 5, Base(4)), Epss(), Epss(5, 0.1m),
            Kev(), Kev(6, "2026-01-02"));
        Assert.True(result.ListedByCutoff);
        Assert.Null(result.ListingDate);
        Assert.Equal(0, result.ContinuousCoverage);
        Assert.Equal(6, result.Candidates.Length);
        Assert.All(result.Candidates, x => Assert.Equal(Disposition.Disputed, x.Disposition));
        Assert.All(result.Providers, x => Assert.Equal(Availability.Conflicting, x.State));
    }

    [Theory]
    [InlineData("4.0")]
    [InlineData("3.1")]
    [InlineData("3.0")]
    [InlineData("2.0")]
    public void SupportedVersionsPreserveProvenance(string version)
    {
        var result = Prepare(Nvd(1, 5, Base(10, version)));
        Assert.Equal(1m, result.C);
        Assert.Equal(version, result.Cvss!.Raw.Version);
        Assert.Equal(10, result.Cvss.RowId);
        Assert.Equal("alpha", result.Cvss.Raw.Contributor);
        Assert.Equal("synthetic", result.Cvss.Raw.Vector);
    }

    [Fact]
    public void AuthorityPrecedesLexicalOrder()
    {
        var result = Prepare(Nvd(1, 5, Base(), Base(8,"4.0","Secondary"), Base(5,"4.0","Primary","z")));
        Assert.Equal(0.5m, result.C);
        Assert.Equal("z", result.Cvss!.Raw.Contributor);
        var conflict = Prepare(Nvd(1, 5, Base(), Base(5, source: "z")));
        Assert.Null(conflict.C);
        Assert.Contains("EqualAuthorityConflict", conflict.Providers[0].Reasons);
        Assert.Equal(2, conflict.Candidates.Single().Metrics.Length);
    }

    [Fact]
    public void RawOnlyAndDisagreements()
    {
        var nvd = Nvd(1, 5, Base());
        var epss = Epss();
        var raw = new[] { nvd with { Metrics = [] }, epss with { Epss = null } };
        Assert.Equal(0, Prepare(raw).ContinuousCoverage);
        Assert.Equal(2, Run(FusionMode.Reconstruction, raw).ContinuousCoverage);
        var metric = nvd.Metrics.Single();
        var result = Prepare(nvd with { Metrics = [metric with { Value = metric.Value with { BaseScore = 2 } }] },
            epss with { Epss = epss.Epss! with { Percentile = 0 } });
        Assert.Equal(0, result.ContinuousCoverage);
        Assert.All(result.Candidates, x => Assert.Equal(Availability.Conflicting, x.State));
        Assert.Null(Prepare(nvd with { Snapshot = nvd.Snapshot! with { Modified = Now } }).C);
    }

    [Fact]
    public void ZeroIsEligibleAndOutOfRangeIsBlocked()
    {
        var result = Prepare(Nvd(1, 5, Base(0)), Epss(score: 0));
        Assert.Equal(0m, result.C);
        Assert.Equal(0m, result.E);
        Assert.Equal(2, result.ContinuousCoverage);
        Assert.Equal(0, Prepare(Nvd(1, 5, Base(11)), Epss(score: -1)).ContinuousCoverage);
    }

    [Fact]
    public void FreshnessUsesDifferentClocks()
    {
        var old = Nvd(1, 5, Base());
        old = Row(1, "NVD", old.PayloadJson.Replace("2026-06-05", "2026-01-05")) with
            { RetrievedAtUtc = Now.AddDays(-91) };
        var result = Run(FusionMode.Reconstruction, old, Kev() with { RetrievedAtUtc = Now.AddDays(-91) },
            Epss(age: 8));
        Assert.Equal(0.9m, result.C);
        Assert.True(result.ListedByCutoff);
        Assert.Null(result.E);
        Assert.Equal(Availability.Stale, result.Providers[1].State);
        Assert.Equal(2, result.Candidates.Count(x => x.Reasons.Contains("OldRetrieval")));
        Assert.Equal(0.6m, Prepare(Epss(age: 7)).E);
        Assert.DoesNotContain("OldRetrieval", Prepare(Kev() with { RetrievedAtUtc = Now.AddDays(-90) }).Candidates[0].Reasons);
    }

    [Fact]
    public void OrderCultureAndRepeatedRuns()
    {
        var rows = new[] { Nvd(1, 5, Base(), Base(6, source: "I")), Epss(age: 9) with { Epss = null }, Kev() };
        var expected = Serialize(Prepare(rows));
        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("fa-IR");
            Assert.Equal(expected, Serialize(Prepare([.. rows.Reverse()])));
            Assert.Equal(expected, Serialize(Prepare(rows)));
            var codes = Prepare(rows).Candidates[1].Reasons;
            Assert.Equal(codes.Order(StringComparer.Ordinal), codes);
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    [Fact]
    public void RequestAndResourceGuards()
    {
        Assert.Throws<ArgumentException>(() => new FusionRequest("bad", Now, FusionMode.Observed));
        Assert.Throws<ArgumentException>(() => new FusionRequest(Cve, Now.ToOffset(TimeSpan.FromHours(1)), FusionMode.Observed));
        Assert.Equal(Cve, new FusionRequest(" cve-2021-44228 ", Now, FusionMode.Observed).CveId);
        Assert.Throws<InvalidDataException>(() => Prepare([.. Enumerable.Repeat(Epss(), FusionLimits.Records + 1)]));
        Assert.Throws<InvalidDataException>(() => FusionLimits.Check([FusionLimits.Payload + 1]));
        Assert.Throws<InvalidDataException>(() => FusionLimits.Check(Enumerable.Repeat(FusionLimits.Payload, 5)));
        Assert.Throws<OperationCanceledException>(() => FusionPreparer.Prepare(
            new FusionInput(new FusionRequest(Cve, Now, FusionMode.Observed), []), new(), new CancellationToken(true)));
    }
    [Fact]
    public void EquivalentRepresentationsAndTypedOwnership()
    {
        var a = Base(5, source: "a");
        var b = Base(5, source: "b");
        var result = Prepare(Nvd(1, 5, a, b), Nvd(4, 5, b, a));
        Assert.Equal(0.5m, result.C);
        Assert.Equal(4, result.Providers[0].RepresentativeId);
        Assert.Equal("a", result.Cvss!.Raw.Contributor);
        Assert.Contains(result.Candidates[1].Metrics, x => x.Reason == "LowerMetricPrecedence");
        var wrong = Kev() with { Epss = Epss().Epss };
        Assert.Null(Prepare(wrong).ListedByCutoff);
        var nvd = Nvd(1, 5, a);
        Assert.Null(Prepare(nvd with { Metrics = [nvd.Metrics.Single() with { RecordId = 55 }] }).C);
    }

    [Fact]
    public void DatePrecisionAndPolicyInputs()
    {
        var row = Epss(age: 8);
        var request = new FusionRequest(Cve, Now, FusionMode.Observed);
        var result = FusionPreparer.Prepare(new FusionInput(request, [row, Kev()]), new FreshnessPolicy(8), default);
        Assert.Equal(0.6m, result.E);
        Assert.Null(result.Candidates[1].EffectiveAtUtc);
        Assert.Equal("Widget", result.Candidates[1].Kev!.Product);
        Assert.Equal("$.dateAdded", result.Candidates[1].Kev!.DatePath);
        Assert.Equal(8, result.Candidates[0].EffectiveAgeDays);
        Assert.Equal(TimeSpan.Zero, result.Candidates[0].RetrievalAge);
        Assert.Equal(Serialize(Run(FusionMode.Reconstruction, row)),
            Serialize(Run(FusionMode.Reconstruction, row, Epss(11) with { RetrievedAtUtc = Now.AddDays(1) })));
    }

}
