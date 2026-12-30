using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ThreatusionProj.Application.Fusion;
using static ThreatusionProj.Application.Fusion.FusionAssessmentIdentity;
using static ThreatusionProj.Application.Fusion.FusionCanonicalSerializer;
using static ThreatusionProj.Application.Fusion.FusionPolicyCatalog;
using static ThreatusionProj.Tests.FusionPreparationTests;

namespace ThreatusionProj.Tests;

public class FusionAssessmentIdentityTests
{
    private static EvidenceCandidate N(decimal score = 9) =>
        Nvd(1, 5, new Metric("", "3.1", "Primary", "alpha", score, "HIGH", "synthetic"));

    private static FusionExplanation Explain(EvidenceCandidate[] rows, FusionScoringPolicy? policy = null,
        FusionMode mode = FusionMode.Observed, DateTimeOffset? cutoff = null, string cve = Cve)
    {
        policy ??= Pilot;
        var request = new FusionRequest(cve, cutoff ?? Now, mode);
        var prepared = FusionPreparer.Prepare(new(request, [.. rows]), policy.Freshness, default);
        return FusionExplanationBuilder.Build(FusionScoringEngine.Score(prepared, policy));
    }

    private static FusionExplanation Example(int i)
    {
        var n = N();
        var e = Epss();
        var k = Kev();
        return i switch
        {
            1 => Explain([n, e, k]),
            2 => Explain([n, e]),
            3 => Explain([k]),
            4 => Explain([k], WithoutOverride),
            5 => Explain([N(0), Epss(score: 0)]),
            6 => Explain([n, e, Epss(4, 0.3m)]),
            7 => Explain([k with { PayloadHash = new string('A', 64) }]),
            8 => Explain([k with { PayloadHash = null }]),
            9 => Explain([k with { PayloadHash = "bad digest  " }]),
            10 => Explain([n, e, k], mode: FusionMode.Reconstruction),
            11 => Explain([n, e, k], Equal),
            12 => Explain([n, e, k], cutoff: Now.AddTicks(10)),
            13 => Explain([n]),
            14 => Explain([e]),
            15 => Explain([n, Epss(age: 8)]),
            16 => Explain([k, Kev(4, "2026-02-01")]),
            17 => Explain([Nvd(1, 5, new Metric("", "3.1", "Primary", "alpha", 9, "HIGH", "A"),
                new Metric("", "3.1", "Primary", "beta", 7, "HIGH", "B")), e]),
            18 => Explain([n, e with { Epss = e.Epss! with { Score = 0.2m } }]),
            _ => throw new ArgumentOutOfRangeException(nameof(i))
        };
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    [InlineData(11)]
    [InlineData(12)]
    [InlineData(13)]
    [InlineData(14)]
    [InlineData(15)]
    [InlineData(16)]
    [InlineData(17)]
    [InlineData(18)]
    public void SyntheticRoundTrip(int i)
    {
        var explanation = Example(i);
        var before = Encode(explanation);
        var frozen = Freeze(explanation);
        var projection = frozen.Projection;
        var p = projection.Parent;
        Assert.Equal(before, Encode(explanation));
        Assert.Equal(explanation.Decision.Features.Candidates.Length, projection.Evidence.Length);
        Assert.DoesNotContain("PayloadJson", frozen.CanonicalInput);
        Assert.Equal(Preview(explanation.Decision.Features, explanation.Decision.Policy),
            (frozen.CanonicalInput, p.Fingerprint));
        var restored = Restore(projection with { Evidence = [.. projection.Evidence.Reverse()] });
        Assert.Equal(before, Encode(restored.Explanation));
        Assert.Equal(frozen.CanonicalInput, restored.CanonicalInput);
        Assert.Equal(p, restored.Projection.Parent);
        Assert.Equal(explanation.Decision.PriorityScore, p.Score);
        Assert.All(new[] { p.PolicyHash, p.Fingerprint, p.ResultHash }, s => Assert.Matches("^[0-9A-F]{64}$", s));
        var sample = Encode(new { Synthetic = true, Verified = true, frozen.CanonicalInput, projection.Parent, projection.Evidence });
        var path = Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "Phase5F1C",
            FormattableString.Invariant($"synthetic-{i:D2}.json"));
        Assert.Equal(File.ReadAllText(path).TrimEnd('\r', '\n'), sample);
    }

    [Fact]
    public void GoldenDigestsFromIndependentPythonVerification()
    {
        var p = Freeze(Example(1)).Projection.Parent;
        Assert.Equal("9D29127EBCF6D69FEA8E9B6894D6B1C75832AE40381E702C036B63DF928132C5", p.PolicyHash);
        Assert.Equal("782A95486BC403B22F99BD819F3BE45887D12FA0A51A365FB013F388E8E268AD", p.Fingerprint);
        Assert.Equal("B9CBD2A440BFF5AE75B20D7BAFA2772B826B9B6DB2E3C2C4EB7EB984087E9537", p.ResultHash);
    }

    [Fact]
    public void FrozenPrecisionAndColumnPrecision()
    {
        var n = N();
        var exact = n.Snapshot!.Modified!.Value.AddTicks(7);
        var e = Explain([n with { Snapshot = n.Snapshot with { Modified = exact } }]);
        var frozen = Restore(Freeze(e).Projection);
        Assert.Equal(exact, frozen.Explanation.Decision.Features.Candidates.Single().Snapshot!.Modified);
        Assert.Equal(FusionRequest.Microseconds(exact), frozen.Projection.Evidence.Single().EffectiveAtUtc);

        // A retained timestamp can be more precise than the query column.
        var invalid = Explain([n with { RetrievedAtUtc = Now.AddDays(-6) }]);
        var f = invalid.Decision.Features;
        var candidate = f.Candidates.Single() with { EffectiveAtUtc = exact, EffectiveAge = Now - exact };
        var detailed = invalid with
        {
            Decision = invalid.Decision with { Features = f with { Candidates = [candidate] } }
        };
        var roundTrip = Restore(Freeze(detailed).Projection);
        Assert.Equal(exact, roundTrip.Explanation.Decision.Features.Candidates.Single().EffectiveAtUtc);
        Assert.Equal(FusionRequest.Microseconds(exact), roundTrip.Projection.Evidence.Single().EffectiveAtUtc);
        Assert.ThrowsAny<Exception>(() => Freeze(detailed with
        {
            Decision = detailed.Decision with
            {
                Features = f with { Candidates = [candidate with { EffectiveDate = new DateOnly(2026, 1, 1) }] }
            }
        }));
    }

    [Fact]
    public void VersionAndFieldCoverage()
    {
        var sample = Freeze(Example(6));
        var p = sample.Projection.Parent;
        foreach (var field in new[] { "fusion-1", "raw-v1", "paired-v1", "selection-v1", "english-v1",
                     "Disputed", "SimultaneousEpssConflict", "Normalized", "TemporalEligible" })
        {
            Assert.Contains(field, sample.CanonicalInput);
            Assert.NotEqual(p.Fingerprint, Hash("Input", sample.CanonicalInput.Replace(field, field + "2")));
        }
        foreach (var field in new[] { "Insufficient", "SimultaneousEpssConflict", "Quality", "Trace", "english-v1" })
        {
            Assert.Contains(field, p.Decision);
            Assert.NotEqual(p.ResultHash, Hash("Result", p.Decision.Replace(field, field + "2")));
        }
        var e = sample.Explanation;
        var issue = e.Issues.First(x => !x.Participants.IsEmpty);
        var invalid = issue with { Participants = [new EvidenceReference(999, null, null)] };
        Assert.ThrowsAny<Exception>(() => Freeze(e with { Issues = e.Issues.Replace(issue, invalid) }));
    }

    [Fact]
    public void AlternateChangesIdentityWithoutChangingScore()
    {
        var initial = Freeze(Example(1)).Projection;
        var older = Epss(4, 0.1m, 3);
        var later = Freeze(Explain([older, N(), Epss(), Kev()])).Projection;
        Assert.Equal(initial.Parent.Score, later.Parent.Score);
        Assert.NotEqual(initial.Parent.Fingerprint, later.Parent.Fingerprint);
        Assert.Contains(later.Evidence, x => x.SourceRecordId == 4 && x.Disposition == "alternate");
        Assert.Equal(later.Parent, Restore(later).Projection.Parent);
    }

    [Fact]
    public void MissingInvalidAndContradictoryFields()
    {
        var p = Freeze(Example(8)).Projection;
        var row = p.Evidence.Single();
        var node = JsonNode.Parse(row.Observation)!.AsObject();
        var candidate = node["Candidate"]!.AsObject();
        Assert.True(candidate.Remove("PayloadHash"));
        Assert.ThrowsAny<Exception>(() => Restore(p with { Evidence = [row with { Observation = node.ToJsonString() }] }));
        candidate["PayloadHash"] = " ";
        Assert.ThrowsAny<Exception>(() => Restore(p with { Evidence = [row with { Observation = node.ToJsonString() }] }));
        candidate["PayloadHash"] = null;
        candidate["ComputedHash"] = null;
        Assert.ThrowsAny<Exception>(() => Restore(p with { Evidence = [row with { Observation = node.ToJsonString() }] }));
        Assert.ThrowsAny<Exception>(() => Freeze(Explain([Kev() with { PayloadHash = "bad\0" }])));
    }

    [Fact]
    public void ScalarsAndOrdering()
    {
        var a = new Dictionary<string, object?> { ["z"] = -0.00m, ["a"] = null, ["A"] = new[] { 2, 1 } };
        Assert.Equal("{\"A\":[2,1],\"a\":null,\"z\":\"0\"}", Encode(a));
        Assert.Equal(Encode(a), Encode(a.Reverse().ToDictionary()));
        Assert.NotEqual(Encode(new { A = Array.Empty<int>() }), Encode(new { }));
        Assert.NotEqual(Encode(new { A = new[] { 2, 1 } }), Encode(new { A = new[] { 1, 2 } }));
        Assert.Equal(Encode(new { A = 1.23m }), Encode(new { A = 1.2300m }));
        Assert.Contains("0.0000000000000000000000000001", Encode(new { A = 1e-28m }));
        Assert.Contains("2026-06-10T12:00:00.0000001Z", Encode(new { A = Now.AddTicks(1) }));
        Assert.Contains("2026-06-10", Encode(new { A = DateOnly.FromDateTime(Now.UtcDateTime) }));
        Assert.NotEqual(Encode(new { A = "é" }), Encode(new { A = "e\u0301" }));
        const string unicode = "سلام\n\"\\😀";
        Assert.Equal("{\"A\":\"سلام\\n\\\"\\\\😀\"}", Encode(new { A = unicode }));
        Assert.Equal(unicode, Read<Dictionary<string, string>>(Encode(new { A = unicode }))["A"]);
        Assert.ThrowsAny<Exception>(() => Encode(new { A = "\ud800" }));
        Assert.ThrowsAny<Exception>(() => Encode(new { A = "\0" }));
        Assert.ThrowsAny<Exception>(() => Encode(new { A = Now.ToOffset(TimeSpan.FromHours(1)) }));
        Assert.ThrowsAny<Exception>(() => Encode(new { A = (Integrity)77 }));
        Assert.ThrowsAny<Exception>(() => Encode(new { A = 1.0d }));
    }

    [Theory]
    [InlineData("[]")]
    [InlineData("{\"A\":1,\"\\u0041\":1}")]
    [InlineData("{\"A\":{\"x\":1,\"x\":1}}")]
    [InlineData("{\"A\":1.01}")]
    [InlineData("{\"A\":1e3}")]
    [InlineData("{\"A\":\"\\u0000\"}")]
    public void InvalidJson(string json) => Assert.ThrowsAny<Exception>(() => Read<JsonElement>(json));

    [Fact]
    public void StableUnderCultureAndOrder()
    {
        var expected = Freeze(Example(1)).Projection.Parent;
        var old = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new("fa-IR");
            var reversed = Explain([Kev(), Epss(), N(), Kev(4) with { RetrievedAtUtc = Now.AddSeconds(1) }]);
            Assert.Equal(expected, Freeze(reversed).Projection.Parent);
            var f = reversed.Decision.Features;
            Assert.Equal(expected.Fingerprint, Preview(f with { Candidates = [.. f.Candidates.Reverse()] }, Pilot).Fingerprint);
        }
        finally { CultureInfo.CurrentCulture = old; }
    }

    [Fact]
    public void PolicyRegistrationAndDomains()
    {
        var pilot = RegisteredPolicy(Pilot);
        Assert.Equal(pilot, RegisteredPolicy(Pilot with { CvssWeight = 0.3500m }));
        Assert.Equal(4, new[] { Pilot, Equal, Scaled, WithoutOverride }.Select(x => RegisteredPolicy(x).PolicyHash).Distinct().Count());
        Assert.Throws<ArgumentException>(() => RegisteredPolicy(Pilot with { EngineVersion = "other" }));
        Assert.Throws<ArgumentException>(() => RegisteredPolicy(Pilot with { Comparison = Pilot.Comparison with { KevWeight = 0m } }));
        Assert.Equal(3, new[] { "Policy", "Input", "Result" }.Select(d => Hash(d, pilot.Policy)).Distinct().Count());
    }

    [Fact]
    public void InputSensitivityAndOutputSeparation()
    {
        var original = Freeze(Example(1));
        var p = original.Projection.Parent;
        foreach (int i in new[] { 2, 5, 6, 10, 11, 12, 18 })
        {
            var changed = Freeze(Example(i)).Projection.Parent;
            Assert.NotEqual(p.Fingerprint, changed.Fingerprint);
            Assert.NotEqual(p.ResultHash, changed.ResultHash);
        }
        var k = Kev();
        var variants = new[] { k, Kev(4), Kev(date: "2026-01-02"), k with { RetrievedAtUtc = Now.AddMinutes(-1) },
            k with { PayloadHash = null }, k with { PayloadHash = "" }, k with { PayloadHash = "bad" },
            k with { PayloadJson = "{}" }, k with { PayloadJson = "[]" } };
        Assert.Equal(variants.Length, variants.Select(x => Freeze(Explain([x])).Projection.Parent.Fingerprint).Distinct().Count());
        var other = Explain([k], cve: "CVE-2026-1234");
        Assert.NotEqual(Freeze(Example(3)).Projection.Parent.Fingerprint, Preview(other.Decision.Features, Pilot).Fingerprint);
        Assert.Throws<ArgumentException>(() => Freeze(other));
        var edited = Freeze(original.Explanation with { Summary = "Changed text" }).Projection.Parent;
        Assert.Equal(p.Fingerprint, edited.Fingerprint);
        Assert.NotEqual(p.ResultHash, edited.ResultHash);
        Assert.DoesNotContain("PriorityScore", original.CanonicalInput);
        Assert.DoesNotContain("GeneratedAtUtc", original.CanonicalInput);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    [InlineData("bad ")]
    [InlineData("lower")]
    [InlineData("long")]
    public void ExactIntegrity(string? hash)
    {
        var k = Kev();
        if (hash == "lower") hash = k.PayloadHash!.ToLowerInvariant();
        if (hash == "long") hash = new string('A', 100);
        var x = Assert.Single(Freeze(Explain([k with { PayloadHash = hash }])).Projection.Evidence);
        Assert.Equal(hash, x.OriginalPayloadHash);
        Assert.Equal(k.PayloadHash, x.ComputedPayloadHash);
        Assert.Equal(string.IsNullOrEmpty(hash) ? "missing" : "malformed", x.IntegrityStatus);
        Assert.Equal("missing", EvidenceIntegrityPersistence.Validate(null, null, Integrity.Missing));
    }

    [Fact]
    public void JsonbStyleFormatting()
    {
        static string Reorder(string json)
        {
            var obj = JsonNode.Parse(json)!.AsObject();
            return new JsonObject(obj.Reverse().Select(x =>
                KeyValuePair.Create(x.Key, x.Value?.DeepClone()))).ToJsonString(new() { WriteIndented = true })
                .Replace("\"Format\": 1,", "\"Format\": 1.00,");
        }
        var p = Freeze(Example(1)).Projection;
        Assert.Equal(p.Parent, Restore(new(p.Parent with
            { Policy = Reorder(p.Parent.Policy), Decision = Reorder(p.Parent.Decision) },
            [.. p.Evidence.Select(x => x with { Observation = Reorder(x.Observation) })])).Projection.Parent);
    }

    [Fact]
    public void RejectCorruption()
    {
        var p = Freeze(Example(1)).Projection;
        var a = p.Parent;
        var x = p.Evidence[0];
        void Reject(FusionPersistenceProjection bad) => Assert.ThrowsAny<Exception>(() => Restore(bad));
        Reject(p with { Evidence = p.Evidence.RemoveAt(0) });
        Reject(p with { Evidence = p.Evidence.SetItem(1, x) });
        Reject(p with { Evidence = p.Evidence.Add(x) });
        Reject(p with { Evidence = p.Evidence.SetItem(0, Freeze(Example(12)).Projection.Evidence[0]) });
        foreach (var row in new[] { x with { SourceRecordId = 100 }, x with { OriginalPayloadHash = "" },
            x with { IntegrityStatus = "unknown" }, x with { ComputedPayloadHash = null },
            x with { Observation = x.Observation.Replace("alpha", "beta") },
            x with { Observation = x.Observation.Replace("\"Format\":1", "\"Format\":2") } })
            Reject(p with { Evidence = p.Evidence.SetItem(0, row) });
        foreach (var parent in new[] { a with { Score = null }, a with { Tier = "standard" },
            a with { Quality = "review" }, a with { ResultHash = "x" }, a with { Fingerprint = a.PolicyHash },
            a with { PolicyHash = a.ResultHash }, a with { Policy = "{}" },
            a with { Decision = a.Decision.Replace("english-v1", "english-v2") },
            a with { Decision = a.Decision.Replace("Verified historical", "Edited historical") } })
            Reject(p with { Parent = parent });
    }

    [Fact]
    public void RejectInvalidContracts()
    {
        var e = Example(1);
        Assert.ThrowsAny<Exception>(() => Freeze(e with { RendererVersion = "v2" }));
        Assert.ThrowsAny<Exception>(() => Freeze(e with { Decision = e.Decision with { Tier = PriorityTier.Standard } }));
        Assert.ThrowsAny<Exception>(() => Freeze(e with { Trace = [e.Trace[0] with { RecordId = 77 }, .. e.Trace.Skip(1)] }));
        Assert.ThrowsAny<Exception>(() => Freeze(Explain([N(), Kev() with { ExternalId = new string('x', 151) }])));
        Assert.ThrowsAny<Exception>(() => Freeze(Explain([N(), Kev() with { Code = new string('x', 31) }])));
        var empty = Explain([]);
        Assert.NotEmpty(Preview(empty.Decision.Features, Pilot).Fingerprint);
        Assert.Throws<ArgumentException>(() => Freeze(empty));
        var ct = new CancellationToken(true);
        Assert.Throws<OperationCanceledException>(() => Freeze(e, ct));
        Assert.Throws<OperationCanceledException>(() => Preview(e.Decision.Features, Pilot, ct));
        Assert.Throws<OperationCanceledException>(() => Restore(Freeze(e).Projection, ct));
    }
}
