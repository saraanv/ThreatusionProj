using System.Collections.Immutable;
using static System.FormattableString;

namespace ThreatusionProj.Application.Fusion;

public static class FusionExplanationBuilder
{
    public static FusionExplanation Build(FusionScoringResult result, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        var r = ExplanationInput.Validate(result, token);
        var f = r.Features;
        var issues = FusionConflictAnalyzer.Analyze(r, token);
        var links = issues.SelectMany(i => i.Participants.Select(p => (p.RecordId, i.Id)))
            .ToLookup(x => x.RecordId, x => x.Id);
        var trace = ImmutableArray.CreateBuilder<EvidenceTrace>();
        foreach (var x in f.Candidates)
        {
            token.ThrowIfCancellationRequested();
            var rules = new List<string>();
            if (r.PriorityRule.SourceRecordId == x.RecordId) rules.Add(r.PriorityRule.Code);
            if (r.Contributions.Any(t => t.SourceRecordId == x.RecordId && t.Value.HasValue))
            {
                rules.Add(x.Code == "NVD" ? r.CvssBaseline.Model : r.EpssBaseline.Model);
                if (r.PriorityScore.HasValue) rules.AddRange([r.Weighted.Model, r.Operational.Model]);
            }
            if (r.ExperimentalKevWeighted.Contributions.Any(t => t.SourceRecordId == x.RecordId && t.Points.HasValue))
                rules.Add(r.ExperimentalKevWeighted.Result.Model);
            if (r.Quality.Flags.Any(flag => flag.SourceRecordId == x.RecordId)) rules.Add(r.Policy.QualityRules);
            trace.Add(new(x.RecordId, FusionConflictAnalyzer.Feature(x.Code),
                x.EffectiveDate.HasValue ? "day" : x.EffectiveAtUtc.HasValue ? "timestamp" : "unknown",
                x.Disposition, [.. links[x.RecordId].Distinct()], [.. rules.Order(StringComparer.Ordinal)]));
        }
        var features = f.Providers.Select(p => ExplainFeature(f, p)).ToImmutableArray();
        var numerical = r.PriorityScore.HasValue
            ? Invariant($"{r.Operational.Model} uses relative weights {r.Policy.CvssWeight} for C and {r.Policy.EpssWeight} for E. {Ratio(r.Operational)} composite prioritization points. {r.Policy.Rounding} display residual {r.RoundingDifference}.") +
              (r.PriorityScore == 0 ? " Zero is a calculated result." : "")
            : "Both eligible continuous signals are required. No composite points are available. Missing " +
              string.Join(" and ", r.Contributions.Where(x => x.Value == null).Select(x => x.Signal)) + ".";
        var comparison = $"Severity baseline {Ratio(r.CvssBaseline)}. Scaled EPSS baseline {Ratio(r.EpssBaseline)}. " +
            $"{r.Weighted.Model} {Ratio(r.Weighted)}. Experimental {r.ExperimentalKevWeighted.Result.Model} " +
            $"{Ratio(r.ExperimentalKevWeighted.Result)}. " +
            (f.ListedByCutoff == true ? "Only the experimental comparison includes a listing term." :
                "Unknown listing status is omitted from the experimental denominator.") +
            " Comparison points do not determine queue order.";
        var priority = r.Tier switch
        {
            PriorityTier.Urgent => "Verified historical listing activates the priority override without adding operational points." +
                (r.PriorityScore.HasValue ? "" : " Unscored urgent cases retain the same urgent review obligation."),
            PriorityTier.Standard => "The eligible continuous score enters the normal review queue without an urgent assignment.",
            _ => "No continuous score or active urgent rule is available. This does not establish absence of exploitation."
        };
        if (f.ListedByCutoff == true && !r.Policy.KevOverride)
            priority += " The override is disabled. The verified positive remains evidence.";
        var quality = r.Quality.Label switch
        {
            QualityLabel.Supported => "Both continuous features are eligible without material review flags.",
            QualityLabel.Insufficient => "Continuous coverage is incomplete and no verified listing is available.",
            _ when f.ContinuousCoverage < 2 => "Verified listing with incomplete continuous coverage requires review independently of the override.",
            _ => "Continuous coverage is complete but material evidence limitations require review."
        };
        var temporal = Invariant($"{f.Request.CveId} through {f.Request.Cutoff:O} inclusive. ") +
            (f.Request.Mode == FusionMode.Observed ? "Observed within the captured local scope." :
            "Approximate reconstruction. Retrieval cannot prove commit time, historical visibility or normalization readiness.");
        var guidance = Suggestions(issues, r);
        var summary = string.Join("\n", new[] { temporal }.Concat(features.Select(x => x.Summary))
            .Concat([$"Applied {r.Policy.PolicyVersion} with {r.Policy.EngineVersion}.", numerical, comparison, $"{r.Tier} ({r.PriorityRule.Code}). {priority}",
                $"{r.Quality.Label} ({r.Policy.QualityRules}). {quality}"])
            .Concat(issues.Take(8).Select(i => $"{i.Id} — {i.Explanation}"))
            .Concat(issues.Length > 8 ? ["Additional issues are listed in the structured trace."] : Array.Empty<string>()));
        token.ThrowIfCancellationRequested();
        return new FusionExplanation(1, "english-v1", r, features, issues, trace.ToImmutable(), guidance,
            numerical, comparison, priority, quality, temporal, summary);
    }

    private static string Ratio(ModelScore model)
    {
        return model.Score.HasValue ? Invariant($"{model.Numerator}/{model.Denominator} displayed as {model.Score:F2}")
            : "unavailable";
    }

    private static FeatureExplanation ExplainFeature(PreparedFeatures f, ProviderFeature p)
    {
        var x = f.Candidates.FirstOrDefault(c => c.RecordId == p.RepresentativeId);
        string text = x == null ? Invariant($"{p.Code} has {p.RecordCount} local records and no representative. ") :
            Invariant($"{p.Code} record {x.RecordId}, retrieved {x.RetrievedAtUtc:O}, {x.Disposition}. ");
        if (p.Code == "NVD")
        {
            if (x?.Cvss?.Raw is { } m)
                text += Invariant($"Audit CVSS {m.Version} base {m.BaseScore} of 10 at {m.Path}, contributor {m.Contributor ?? "unspecified"}, type {m.Type ?? "unspecified"}. ");
            text += f.C.HasValue ? Invariant($"Base divided by ten yields C = {f.C}. ") : "C unavailable. ";
            text += "Modification precedes retrieval and ID in revision ordering. A blocked winning revision prevents fallback. Metric precedence uses version then type, with ordinal ties for equivalent scores.";
        }
        if (p.Code == "EPSS")
        {
            if (x?.Epss is { } e)
                text += Invariant($"Audit probability {e.Score}, percentile {e.Percentile}, score day {x.EffectiveDate:yyyy-MM-dd}, age {x.EffectiveAgeDays} days, limit {f.Policy.EpssDays}. ");
            text += f.E.HasValue ? Invariant($"Eligible E = {f.E}. ") : "E unavailable. ";
            text += "Score day precedes retrieval and ID. Percentile is separate context.";
        }
        if (p.Code == "CISA_KEV")
            text += f.ListedByCutoff != true ? "Listing status is unknown within this scope." :
                (f.ListingDate.HasValue ? Invariant($"Verified historical listing dated {f.ListingDate:yyyy-MM-dd}. ")
                : "Historical listing verified with disputed date. ") +
                "Listing does not establish current membership or exploitation onset.";
        text += $" Provider state {p.State}.";
        return new(p.Code, FusionConflictAnalyzer.Feature(p.Code), p.RepresentativeId, p.State, p.Eligible,
            p.Reasons, text);
    }

    private static ImmutableArray<ReviewSuggestion> Suggestions(ImmutableArray<EvidenceIssue> issues, FusionScoringResult r)
    {
        var items = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var issue in issues.Where(x => x.Review))
        {
            var suggestion = issue.Code switch
            {
                "EqualAuthorityConflict" => ("Cvss", "Inspect the equal-authority metric alternatives."),
                "RevisionConflict" => ("Revision", "Compare the incompatible NVD revisions."),
                "SimultaneousEpssConflict" => ("Epss", "Investigate simultaneous EPSS observations."),
                "ListingDateConflict" => ("Listing", "Verify the disputed listing dates."),
                "StaleEpss" => ("Freshness", "Consider obtaining a newer EPSS observation."),
                "MissingNormalization" => ("Normalization", "Check whether normalized evidence is available."),
                _ when issue.Category == IssueKind.Integrity => ("Integrity", "Inspect failed integrity checks."),
                _ when issue.Category == IssueKind.Representation => ("Representation", "Compare raw and normalized representations."),
                _ => ("Review", "Inspect the referenced issue and its recorded limitations.")
            };
            items[suggestion.Item1] = suggestion.Item2;
        }
        if (r.Tier == PriorityTier.Urgent && r.PriorityScore == null)
            items["Urgent"] = "Maintain urgent review despite incomplete continuous coverage.";
        return [.. items.Select(x => new ReviewSuggestion(x.Key, x.Value))];
    }
}
