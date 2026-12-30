using System.Collections.Immutable;
using static ThreatusionProj.Application.Fusion.FusionCanonicalSerializer;

namespace ThreatusionProj.Application.Fusion;

public sealed record FrozenParent(string CveId, DateTimeOffset AsOfUtc, string Mode,
    string PolicyVersion, string EngineVersion, string PolicyHash, string Policy,
    string Fingerprint, string ResultHash, string Tier, decimal? Score, string Quality, string Decision);

public sealed record FrozenEvidence(long SourceRecordId, string SourceCode, string ExternalRecordId,
    string? OriginalPayloadHash, string? ComputedPayloadHash, string IntegrityStatus,
    DateTimeOffset RetrievedAtUtc, DateTimeOffset? EffectiveAtUtc, DateOnly? EffectiveDate,
    string Disposition, string Observation);

public sealed record FusionPersistenceProjection(FrozenParent Parent, ImmutableArray<FrozenEvidence> Evidence);
public sealed record FrozenAssessment(FusionExplanation Explanation, string CanonicalInput,
    FusionPersistenceProjection Projection);

public static class FusionAssessmentIdentity
{
    // Allow expanded metric, trace and escaping data, but bound untrusted JSON before DOM parsing.
    private const long DocumentBudget = 8L * FusionLimits.Total;

    private sealed record Versions(int Format, string Selection, string RawParser, string PairedParser,
        string Scoring, int ExplanationSchema, string Renderer);
    private static readonly Versions V1 = new(1, "selection-v1", "raw-v1", "paired-v1",
        "scoring-v1", 1, "english-v1");

    private sealed record PolicyDocument(Versions Versions, FusionScoringPolicy Settings);
    private sealed record InputDocument(Versions Versions, string PolicyVersion, string EngineVersion,
        string PolicyHash, PreparedFeatures Features);
    private sealed record ResultDocument(Versions Versions, string PolicyHash, string Fingerprint,
        FusionExplanation Explanation);
    private sealed record ObservationDocument(int Format, string Fingerprint, CandidateDecision Candidate);

    public static (string Policy, string PolicyHash) RegisteredPolicy(FusionScoringPolicy policy)
    {
        var content = Encode(new PolicyDocument(V1, FusionPolicyCatalog.Validate(policy)));
        return (content, Hash("Policy", content));
    }

    public static (string CanonicalInput, string Fingerprint) Preview(PreparedFeatures features,
        FusionScoringPolicy policy, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        var (_, hash) = RegisteredPolicy(policy);
        return Identify(ScoringInput.Validate(features, policy, token), policy, hash, token);
    }

    private static (string, string) Identify(PreparedFeatures features, FusionScoringPolicy policy,
        string hash, CancellationToken token)
    {
        foreach (var x in features.Candidates)
        {
            token.ThrowIfCancellationRequested();
            Require(x.Metrics.Length <= FusionLimits.Metrics && x.ComputedHash != null &&
                x.RetrievedAtUtc.UtcTicks % 10 == 0 && !(x.EffectiveAtUtc != null && x.EffectiveDate != null));
            Require(x.Extractor == (features.Request.Mode == FusionMode.Observed && x.Code != "CISA_KEV"
                ? V1.PairedParser : V1.RawParser));
            EvidenceIntegrityPersistence.Validate(x.PayloadHash, x.ComputedHash, x.Integrity);
        }
        var input = Encode(new InputDocument(V1, policy.PolicyVersion, policy.EngineVersion, hash, features));
        Require(input.Length <= DocumentBudget);
        token.ThrowIfCancellationRequested();
        return (input, Hash("Input", input));
    }

    public static FrozenAssessment Freeze(FusionExplanation explanation, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        var r = ExplanationInput.Validate(explanation.Decision, token);
        var f = r.Features;
        var request = f.Request;
        var p = r.Policy;
        Require(f.Candidates.Any(x => x.ExternalId == request.CveId && x.Code is "NVD" or "EPSS" or "CISA_KEV")
            && Fits(request.CveId, 50) && Fits(p.PolicyVersion, 100)
            && Fits(p.EngineVersion, 100) && (r.PriorityScore is not decimal score || decimal.Round(score, 2) == score));
        Require(explanation.SchemaVersion == V1.ExplanationSchema && explanation.RendererVersion == V1.Renderer);
        Require(f.Candidates.All(x => x.Metrics.Length <= FusionLimits.Metrics));
        ValidateLinks(explanation, r, token);
        var (policy, policyHash) = RegisteredPolicy(p);
        var (input, fingerprint) = Identify(f, p, policyHash, token);
        // The empty candidate slot is filled exclusively from the child observations.
        var compact = explanation with { Decision = r with { Features = f with { Candidates = [] } } };
        var result = Encode(new ResultDocument(V1, policyHash, fingerprint, compact));
        var parent = new FrozenParent(request.CveId, request.Cutoff, request.Mode.ToString().ToLowerInvariant(),
            p.PolicyVersion, p.EngineVersion, policyHash, policy, fingerprint, Hash("Result", result),
            r.Tier.ToString().ToLowerInvariant(), r.PriorityScore, r.Quality.Label.ToString().ToLowerInvariant(), result);
        var children = ImmutableArray.CreateBuilder<FrozenEvidence>(f.Candidates.Length);
        long size = (long)policy.Length + result.Length;
        foreach (var x in f.Candidates)
        {
            token.ThrowIfCancellationRequested();
            Require(x.RecordId > 0 && Fits(x.Code, 30) && Fits(x.ExternalId, 150));
            var status = EvidenceIntegrityPersistence.Validate(x.PayloadHash, x.ComputedHash, x.Integrity);
            var observation = Encode(new ObservationDocument(V1.Format, fingerprint, x));
            size += observation.Length;
            Require(size <= DocumentBudget);
            children.Add(new(x.RecordId, x.Code, x.ExternalId, x.PayloadHash, x.ComputedHash, status,
                x.RetrievedAtUtc, x.EffectiveAtUtc is { } t ? FusionRequest.Microseconds(t) : null,
                x.EffectiveDate, x.Disposition.ToString().ToLowerInvariant(), observation));
        }
        return new(explanation with { Decision = r }, input, new(parent, children.MoveToImmutable()));
    }

    public static FrozenAssessment Restore(FusionPersistenceProjection stored, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        var parent = stored.Parent;
        Require(!stored.Evidence.IsDefaultOrEmpty && stored.Evidence.Length <= FusionLimits.Records &&
            parent.AsOfUtc.Offset == TimeSpan.Zero);
        Require((long)parent.Policy.Length + parent.Decision.Length +
            stored.Evidence.Sum(x => (long)x.Observation.Length) <= DocumentBudget);
        var policy = Read<PolicyDocument>(parent.Policy);
        var result = Read<ResultDocument>(parent.Decision, out var decision);
        var e = result.Explanation;
        var r = e.Decision;
        Require(policy.Versions == V1 && result.Versions == V1 && policy.Settings == r.Policy &&
            result.PolicyHash == parent.PolicyHash && result.Fingerprint == parent.Fingerprint &&
            r.Features.Candidates.IsEmpty && e.Trace.Length == stored.Evidence.Length);
        var candidates = ImmutableArray.CreateBuilder<CandidateDecision>(stored.Evidence.Length);
        var rows = stored.Evidence.OrderBy(x => x.SourceRecordId).ToArray();
        foreach (var row in rows)
        {
            token.ThrowIfCancellationRequested();
            var doc = Read<ObservationDocument>(row.Observation);
            Require(doc.Format == V1.Format && doc.Fingerprint == parent.Fingerprint &&
                doc.Candidate.RecordId == row.SourceRecordId && row.RetrievedAtUtc.Offset == TimeSpan.Zero &&
                (row.EffectiveAtUtc == null || row.EffectiveAtUtc.Value.Offset == TimeSpan.Zero));
            candidates.Add(doc.Candidate);
        }

        var full = r.Features with { Candidates = candidates.MoveToImmutable() };
        var restored = Freeze(e with { Decision = r with { Features = full } }, token);
        var expected = restored.Projection.Parent;
        Require(parent with { Policy = expected.Policy, Decision = expected.Decision } == expected &&
            decision == expected.Decision);
        for (int i = 0; i < rows.Length; i++)
        {
            var child = restored.Projection.Evidence[i];
            Require(rows[i] with { Observation = child.Observation } == child);
        }
        return restored;
    }

    private static bool Fits(string s, int size)
    {
        return !string.IsNullOrWhiteSpace(s) && s.EnumerateRunes().Count() <= size;
    }

    private static void Require(bool valid)
    {
        if (!valid) throw new ArgumentException("Invalid frozen fusion assessment.");
    }

    private static void ValidateLinks(FusionExplanation e, FusionScoringResult r, CancellationToken token)
    {
        var f = r.Features;
        Require(e.Features.Length == f.Providers.Length && e.Trace.Length == f.Candidates.Length &&
            new[] { e.Summary, e.Numerical, e.Priority, e.Quality, e.Temporal, e.Comparison }
                .All(x => !string.IsNullOrWhiteSpace(x)));
        foreach (var (feature, provider) in e.Features.Zip(f.Providers))
            Require(feature.Provider == provider.Code && feature.Feature == FusionConflictAnalyzer.Feature(provider.Code)
                && feature.State == provider.State && feature.Eligible == provider.Eligible &&
                feature.RepresentativeId == provider.RepresentativeId && feature.Reasons.SequenceEqual(provider.Reasons)
                && !string.IsNullOrWhiteSpace(feature.Summary));

        var rows = f.Candidates.ToDictionary(x => x.RecordId);
        var issues = new HashSet<string>(StringComparer.Ordinal);
        var references = new HashSet<(long, string?, long?)>();
        foreach (var x in f.Candidates)
        {
            references.Add((x.RecordId, x.Epss?.ScorePath ?? x.Kev?.DatePath, x.Epss?.RowId));
            references.Add((x.RecordId, "$.lastModified", x.Snapshot?.Id));
            foreach (var m in x.Metrics) references.Add((x.RecordId, m.Raw.Path, m.RowId));
        }
        foreach (var issue in e.Issues)
        {
            token.ThrowIfCancellationRequested();
            var provider = f.Providers.SingleOrDefault(x => x.Code == issue.Provider);
            Require(issues.Add(issue.Id) && !string.IsNullOrWhiteSpace(issue.Id) &&
                issue.Feature == (issue.Provider == "Scope" ? "All" : FusionConflictAnalyzer.Feature(issue.Provider)) &&
                (issue.Participants.Length > 0 || provider != null || issue.Provider == "Scope") &&
                !string.IsNullOrWhiteSpace(issue.Explanation) &&
                issue.Quality == r.Quality.Label && issue.ScoreAvailable == r.PriorityScore.HasValue &&
                issue.RepresentativeId == provider?.RepresentativeId && issue.FeatureEligible == (provider?.Eligible == true));
            foreach (var link in issue.Participants)
                Require(references.Contains((link.RecordId, link.Path, link.RowId)) && rows[link.RecordId].Code == issue.Provider);
        }
        var links = e.Issues.SelectMany(i => i.Participants.Select(p => (p.RecordId, i.Id)))
            .ToLookup(x => x.RecordId, x => x.Id);
        var policy = r.Policy;
        string[] rules = [policy.OperationalModel, policy.WeightedModel, policy.CvssModel, policy.EpssModel,
            policy.Comparison.Model, policy.QualityRules, r.PriorityRule.Code];
        foreach (var (trace, row) in e.Trace.Zip(f.Candidates))
            Require(trace.RecordId == row.RecordId && trace.Disposition == row.Disposition &&
                trace.Feature == FusionConflictAnalyzer.Feature(row.Code) &&
                trace.Precision == (row.EffectiveDate != null ? "day" : row.EffectiveAtUtc != null ? "timestamp" : "unknown") &&
                trace.IssueIds.SequenceEqual(links[row.RecordId].Distinct()) && trace.Rules.All(rules.Contains));
    }
}
