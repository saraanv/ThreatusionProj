using System.Collections.Immutable;
using System.Globalization;

namespace ThreatusionProj.Application.Fusion;

public enum IssueKind { Comparable, Representation, Identity, Integrity, Validity, Availability, Freshness, Historical, Unknown }
public enum Resolution { Precedence, Blocking, PositiveRetained, Excluded, Unknown }

public sealed record EvidenceReference(long RecordId, string? Path, long? RowId);
public sealed record EvidenceIssue(string Id, IssueKind Category, string Code, string Provider, string Feature,
    ImmutableArray<EvidenceReference> Participants, long? RepresentativeId, Resolution Resolution,
    bool FeatureEligible, bool ScoreAvailable, QualityLabel Quality, bool Review, string Explanation);
public sealed record ReviewSuggestion(string Code, string Suggestion);
public sealed record EvidenceTrace(long RecordId, string Feature, string Precision, Disposition Disposition,
    ImmutableArray<string> IssueIds, ImmutableArray<string> Rules);
public sealed record FeatureExplanation(string Provider, string Feature, long? RepresentativeId,
    Availability State, bool Eligible, ImmutableArray<string> Reasons, string Summary);
public sealed record FusionExplanation(int SchemaVersion, string RendererVersion, FusionScoringResult Decision,
    ImmutableArray<FeatureExplanation> Features, ImmutableArray<EvidenceIssue> Issues,
    ImmutableArray<EvidenceTrace> Trace, ImmutableArray<ReviewSuggestion> Guidance,
    string Numerical, string Comparison, string Priority, string Quality, string Temporal, string Summary);

internal static class FusionConflictAnalyzer
{
    internal static string Feature(string code)
    {
        return code switch { "NVD" => "C", "EPSS" => "E", "CISA_KEV" => "K", _ => "Unknown" };
    }

    internal static IssueKind Classify(string reason)
    {
        return reason switch
        {
            "EqualAuthorityConflict" or "SimultaneousEpssConflict" or "RevisionConflict" or "ListingDateConflict"
                => IssueKind.Comparable,
            "MetricMismatch" or "EpssMismatch" or "SnapshotMismatch" => IssueKind.Representation,
            "ExternalIdentityMismatch" or "RawIdentityMismatch" or "LinkMismatch" or "ChildIdentityMismatch"
                or "ChildProviderMismatch" or "ProviderMismatch" => IssueKind.Identity,
            "HashMissing" or "HashMalformed" or "HashMismatch" => IssueKind.Integrity,
            "InvalidJson" or "UnsupportedSchema" or "UnsupportedVersion" or "InvalidChronology"
                or "MissingOrInvalidChronology" or "InvalidMetricSchema" or "InvalidMetricType"
                or "InvalidBaseScore" or "InvalidCvss" or "InvalidProbability" => IssueKind.Validity,
            "DeletedNvd" or "MissingNormalization" or "NoCvss" or "NoLocalEvidence"
                or "NoAdmissibleObservation" or "UnknownLocalKevStatus" => IssueKind.Availability,
            "OldRetrieval" or "StaleEpss" => IssueKind.Freshness,
            "ApproximateRetrieval" or "HistoricalVisibilityUnknown" or "MutableStateIgnored" => IssueKind.Historical,
            _ => IssueKind.Unknown
        };
    }

    private static string GroupKey(CandidateDecision x, string code)
    {
        // Only explicitly flagged peers sharing the recorded comparison key belong together.
        return code switch
        {
            "RevisionConflict" when x.EffectiveAtUtc.HasValue => x.EffectiveAtUtc.Value.UtcTicks.ToString(CultureInfo.InvariantCulture),
            "SimultaneousEpssConflict" when x.EffectiveDate.HasValue =>
                FormattableString.Invariant($"{x.EffectiveDate:yyyyMMdd}-{x.RetrievedAtUtc.UtcTicks}"),
            "ListingDateConflict" when x.Kev != null => "listing",
            _ => x.RecordId.ToString(CultureInfo.InvariantCulture)
        };
    }

    private static IEnumerable<EvidenceReference> References(CandidateDecision x, string code)
    {
        if (code == "SnapshotMismatch") return [new(x.RecordId, "$.lastModified", x.Snapshot?.Id)];
        if (x.Code == "NVD")
        {
            var metrics = x.Metrics.Where(m => code == "RevisionConflict" || m.Reason == code)
                .Select(m => new EvidenceReference(x.RecordId, m.Raw.Path, m.RowId)).ToArray();
            if (metrics.Length > 0) return metrics;
        }
        return [new(x.RecordId, x.Epss?.ScorePath ?? x.Kev?.DatePath, x.Epss?.RowId)];
    }

    internal static ImmutableArray<EvidenceIssue> Analyze(FusionScoringResult result, CancellationToken token)
    {
        var f = result.Features;
        var issues = new List<EvidenceIssue>();
        var groups = f.Candidates.SelectMany(x => x.Reasons.Concat(x.Metrics.Select(m => m.Reason).OfType<string>())
            .Where(c => c is not ("LowerPrecedence" or "LowerMetricPrecedence")).Distinct()
            .Select(code => (Item: x, Code: code)))
            .GroupBy(p => (p.Item.Code, Reason: p.Code, Key: GroupKey(p.Item, p.Code)));
        foreach (var group in groups)
        {
            token.ThrowIfCancellationRequested();
            var (provider, code, key) = group.Key;
            var p = f.Providers.FirstOrDefault(x => x.Code == provider);
            var rows = group.Select(x => x.Item).ToArray();
            var refs = rows.SelectMany(x => References(x, code)).OrderBy(x => x.RecordId)
                .ThenBy(x => x.Path, StringComparer.Ordinal).ToImmutableArray();
            var category = Classify(code);
            var resolution = code == "ListingDateConflict" && f.ListedByCutoff == true ? Resolution.PositiveRetained
                : rows.Any(x => x.Disposition == Disposition.Disputed && x.RecordId == p?.RepresentativeId)
                    ? Resolution.Blocking
                : rows.All(x => x.Disposition == Disposition.Excluded) ? Resolution.Excluded
                : rows.All(x => x.Disposition == Disposition.Alternate) ? Resolution.Precedence
                : Resolution.Unknown;
            var detail = code switch
            {
                "EqualAuthorityConflict" => "Equal-authority metrics disagree. Lexical order cannot settle the score.",
                "RevisionConflict" => "Same-time NVD revisions differ in publication or metric content.",
                "SimultaneousEpssConflict" => "EPSS values differ at equal score day and retrieval time.",
                "ListingDateConflict" => "The listing dates disagree. The historical positive remains usable.",
                "MetricMismatch" or "EpssMismatch" or "SnapshotMismatch" => "The stored representation disagrees with retained evidence.",
                "StaleEpss" => "The observation exceeds the policy age limit.",
                "OldRetrieval" => "Old retrieval warrants context. Deduplication can suppress repeated sightings.",
                "MissingNormalization" => "A required normalized representation was unavailable.",
                _ when category == IssueKind.Integrity => "Payload integrity could not be verified.",
                _ when category == IssueKind.Identity => "An identity or ownership check failed.",
                _ when category == IssueKind.Validity => "A validation check failed. Consult the recorded reason.",
                _ => "Only the recorded evidence and reason are available."
            };
            if (category == IssueKind.Comparable && (refs.Length < 2 ||
                (code != "EqualAuthorityConflict" && rows.Length < 2)))
                detail += " Exact participants are unavailable.";
            if (code == "RevisionConflict")
                detail += " References identify flagged revisions and their available metrics, without asserting pairwise disagreement.";
            if (code == "MetricMismatch" && refs.Any(x => x.Path == null))
                detail += " The exact unmatched metric path was not retained.";
            issues.Add(new($"{category}/{provider}/{code}/{key}", category, code, provider, Feature(provider),
                refs, p?.RepresentativeId, resolution, p?.Eligible == true, result.PriorityScore.HasValue,
                result.Quality.Label, code != "NoCvss" && !(code == "OldRetrieval" &&
                    resolution == Resolution.Precedence), detail));
        }
        foreach (var p in f.Providers)
        {
            foreach (var code in p.Reasons.Where(c => c is "NoLocalEvidence" or "NoAdmissibleObservation" ||
                (c is not "LowerPrecedence" && Classify(c) == IssueKind.Unknown &&
                 !issues.Any(i => i.Provider == p.Code && i.Code == c))).Distinct())
                issues.Add(new($"Scope/{p.Code}/{code}", Classify(code), code, p.Code, Feature(p.Code), [],
                    p.RepresentativeId, Resolution.Unknown, p.Eligible, result.PriorityScore.HasValue,
                    result.Quality.Label, code != "NoLocalEvidence", "Provider scope only. No additional evidence is inferred."));
        }
        foreach (var code in f.Limitations.Distinct())
            issues.Add(new($"Scope/history/{code}", Classify(code), code, "Scope", "All", [], null,
                Resolution.Unknown, false, result.PriorityScore.HasValue, result.Quality.Label, true,
                "Historical availability cannot be established exactly."));
        return [.. issues.OrderBy(x => x.Id, StringComparer.Ordinal)];
    }
}
