namespace ThreatusionProj.Application.Fusion;

internal static class ExplanationInput
{
    internal static FusionScoringResult Validate(FusionScoringResult r, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(r);
        var policy = FusionPolicyCatalog.Validate(r.Policy);
        var f = ScoringInput.Validate(r.Features, policy, token);
        var ids = f.Candidates.Select(x => x.RecordId).ToHashSet();
        var q = r.Quality;
        Require(q.ContinuousCoverage == f.ContinuousCoverage && q.Limitations.SequenceEqual(f.Limitations));
        Require(q.PresentProviders.SequenceEqual(f.Providers.Where(x => x.RecordCount > 0).Select(x => x.Code)));
        Require(q.IntegrityIssues.SequenceEqual(f.Candidates.Where(x => x.Integrity != Integrity.Valid).Select(x => x.RecordId)));
        Require(q.TemporalEligible.SequenceEqual(f.Candidates.Where(x => x.TemporalEligible).Select(x => x.RecordId)));
        Require(q.Conflicts.SequenceEqual(f.Candidates.Where(x => x.State == Availability.Conflicting ||
            x.Disposition == Disposition.Disputed).Select(x => x.RecordId)));
        Require(q.IntegrityIssues.Concat(q.Conflicts).Concat(q.TemporalEligible).Concat(q.FreshnessFlags).All(ids.Contains));
        Require(r.Reasons.Contains(r.PriorityRule) && q.Flags.All(r.Reasons.Contains));
        foreach (var reason in r.Reasons)
            Require(reason.SourceRecordId == null || ids.Contains(reason.SourceRecordId.Value));
        var complete = f.ContinuousCoverage == policy.RequiredCoverage;
        var positive = f.ListedByCutoff == true;
        var kev = f.Providers.Single(x => x.Code == "CISA_KEV");
        Require(r.Weighted.Model == policy.WeightedModel && r.Operational.Model == policy.OperationalModel &&
            r.Weighted == (r.Operational with { Model = policy.WeightedModel }));
        Require(r.CvssBaseline.Model == policy.CvssModel && r.EpssBaseline.Model == policy.EpssModel &&
            r.CvssBaseline.Score.HasValue == f.C.HasValue && r.EpssBaseline.Score.HasValue == f.E.HasValue);
        foreach (var baseline in new[] { r.CvssBaseline, r.EpssBaseline })
            Require(baseline.Denominator == 1m && baseline.Numerator.HasValue == baseline.Score.HasValue &&
                baseline.Score is not (< 0 or > 100));
        Require(r.PriorityRule.SourceRecordId == (r.Tier == PriorityTier.Urgent ? kev.RepresentativeId : null));
        var comparison = r.ExperimentalKevWeighted;
        Require(comparison.Result.Model == policy.Comparison.Model);
        Require(r.PriorityScore.HasValue == complete && comparison.Result.Score.HasValue == complete);
        Require(r.Tier switch
        {
            PriorityTier.Urgent => positive && policy.KevOverride && r.PriorityRule.Code == "VerifiedKevPriorityOverride"
                && r.PriorityRule.SourceRecordId == kev.RepresentativeId,
            PriorityTier.Standard => complete && !(positive && policy.KevOverride) && r.PriorityRule.Code == "StandardQueue",
            PriorityTier.Insufficient => !complete && !(positive && policy.KevOverride) &&
                r.PriorityRule.Code == "InsufficientContinuousCoverage",
            _ => false
        });
        Require(q.Label switch
        {
            QualityLabel.Insufficient => !complete && !positive,
            QualityLabel.Supported => complete && q.Flags.IsEmpty,
            QualityLabel.Review => complete ? !q.Flags.IsEmpty : positive,
            _ => false
        });
        if (f.Request.Mode == FusionMode.Reconstruction)
            Require(new[] { "ApproximateRetrieval", "HistoricalVisibilityUnknown", "MutableStateIgnored" }.All(f.Limitations.Contains));
        CheckTerms(f, r.Weighted, r.Contributions, r.RoundingDifference, false, policy);
        CheckTerms(f, comparison.Result, comparison.Contributions, comparison.RoundingDifference, true, policy);
        return r with { Features = f, Reasons = EvidenceQualityEvaluator.Order(r.Reasons) };
    }

    private static void CheckTerms(PreparedFeatures f, ModelScore model, IReadOnlyList<SignalContribution> terms,
        decimal? residual, bool experiment, FusionScoringPolicy policy)
    {
        var hasK = experiment && f.ListedByCutoff == true;
        Require(terms.Count == (hasK ? 3 : 2) && model.Score is not (< 0 or > 100));
        var weights = policy.Comparison;
        for (var i = 0; i < terms.Count; i++)
        {
            var t = terms[i];
            var provider = f.Providers.Single(x => x.Code == (i == 0 ? "NVD" : i == 1 ? "EPSS" : "CISA_KEV"));
            Require(t.SourceRecordId == provider.RepresentativeId && t.Availability == provider.State);
            Require(i switch
            {
                0 => t.Signal == "C" && t.Value == f.C && t.Path == f.Cvss?.Raw.Path && t.RowId == f.Cvss?.RowId
                    && t.Weight == (experiment ? weights.CvssWeight : policy.CvssWeight),
                1 => t.Signal == "E" && t.Value == f.E && t.Path == f.Epss?.ScorePath && t.RowId == f.Epss?.RowId
                    && t.Weight == (experiment ? weights.EpssWeight : policy.EpssWeight),
                _ => t.Signal == "K" && t.Value == 1m && t.Weight == weights.KevWeight && t.RowId == null &&
                    t.Path == f.Candidates.Single(x => x.RecordId == t.SourceRecordId).Kev!.IdentityPath
            });
            Require(t.Points.HasValue == model.Score.HasValue && t.DisplayPoints.HasValue == model.Score.HasValue &&
                t.Numerator.HasValue == model.Score.HasValue && t.Points is not (< 0 or > 100) &&
                t.DisplayPoints is not (< 0 or > 100) && t.EffectiveWeight is > 0 and <= 1);
        }
        // Reconcile existing fields only. Never derive points from the input features.
        Require(terms.Sum(t => t.Weight) == model.Denominator && model.Numerator.HasValue == model.Score.HasValue &&
            residual.HasValue == model.Score.HasValue);
        if (model.Score.HasValue)
            Require(terms.Sum(t => t.Numerator) == model.Numerator &&
                terms.Sum(t => t.DisplayPoints) + residual == model.Score);
    }

    private static void Require(bool valid)
    {
        if (!valid) throw new ArgumentException("Inconsistent scoring result or evidence reference.");
    }
}
