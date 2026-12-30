namespace ThreatusionProj.Application.Fusion;

public static class FusionScoringEngine
{
    public static FusionScoringResult Score(PreparedFeatures features, FusionScoringPolicy policy,
        CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        policy = FusionPolicyCatalog.Validate(policy);
        var f = ScoringInput.Validate(features, policy, token);
        var total = policy.CvssWeight + policy.EpssWeight;
        var cvss = Model(policy.CvssModel, 100m * f.C, 1m, policy);
        var epss = Model(policy.EpssModel, 100m * f.E, 1m, policy);
        var weighted = Model(policy.WeightedModel,
            100m * (policy.CvssWeight * f.C + policy.EpssWeight * f.E), total, policy);
        var operational = weighted with { Model = policy.OperationalModel };
        var complete = weighted.Score.HasValue;
        var c = Contribution(f, "NVD", f.C, policy.CvssWeight, weighted, policy, f.Cvss?.RowId, f.Cvss?.Raw.Path);
        var e = Contribution(f, "EPSS", f.E, policy.EpssWeight, weighted, policy, f.Epss?.RowId, f.Epss?.ScorePath);
        var residual = weighted.Score - (c.DisplayPoints + e.DisplayPoints);

        var kev = f.Providers.Single(x => x.Code == "CISA_KEV");
        var actionable = f.ListedByCutoff == true && policy.KevOverride;
        var tier = actionable ? PriorityTier.Urgent : complete ? PriorityTier.Standard : PriorityTier.Insufficient;
        var rule = actionable ? new ScoringReason("VerifiedKevPriorityOverride", kev.RepresentativeId)
            : new ScoringReason(complete ? "StandardQueue" : "InsufficientContinuousCoverage");
        var quality = EvidenceQualityEvaluator.Evaluate(f);
        var reasons = quality.Flags.ToList();
        reasons.Add(rule);
        reasons.Add(new(complete ? "BothContinuousSignalsEligible" : "InsufficientContinuousCoverage"));
        if (complete) reasons.Add(new("WeightedScoreCalculated"));
        if (f.C == null) reasons.Add(new("MissingEligibleCvss"));
        if (f.E == null) reasons.Add(new("MissingEligibleEpss"));
        if (f.ListedByCutoff == null) reasons.Add(new("UnknownLocalKevStatus"));
        else if (!policy.KevOverride) reasons.Add(new("KevOverrideDisabled", kev.RepresentativeId));
        if (quality.Label == QualityLabel.Review) reasons.Add(new("EvidenceReviewRequired"));
        token.ThrowIfCancellationRequested();
        return new FusionScoringResult(f, policy, cvss, epss, weighted, operational, CompareKev(f, policy), tier, quality,
            [c, e], residual, rule, EvidenceQualityEvaluator.Order(reasons));
    }

    private static KevComparison CompareKev(PreparedFeatures f, FusionScoringPolicy policy)
    {
        var weights = policy.Comparison;
        var denominator = weights.CvssWeight + weights.EpssWeight;
        var sum = weights.CvssWeight * f.C + weights.EpssWeight * f.E;
        var positive = f.ListedByCutoff == true;
        if (positive)
        {
            denominator += weights.KevWeight;
            sum += weights.KevWeight;
        }
        var result = Model(weights.Model, 100m * sum, denominator, policy);
        var c = Contribution(f, "NVD", f.C, weights.CvssWeight, result, policy, f.Cvss?.RowId, f.Cvss?.Raw.Path);
        var e = Contribution(f, "EPSS", f.E, weights.EpssWeight, result, policy, f.Epss?.RowId, f.Epss?.ScorePath);
        if (!positive) return new KevComparison(result, [c, e], result.Score - (c.DisplayPoints + e.DisplayPoints));

        var representative = f.Providers.Single(x => x.Code == "CISA_KEV").RepresentativeId;
        var listing = f.Candidates.Single(x => x.RecordId == representative).Kev!;
        var k = Contribution(f, "CISA_KEV", 1m, weights.KevWeight, result, policy, null, listing.IdentityPath);
        return new KevComparison(result, [c, e, k], result.Score - (c.DisplayPoints + e.DisplayPoints + k.DisplayPoints));
    }

    private static ModelScore Model(string name, decimal? numerator, decimal denominator, FusionScoringPolicy policy)
    {
        return new ModelScore(name, numerator, denominator, numerator.HasValue
            ? Math.Round(numerator.Value / denominator, policy.Scale, policy.Rounding) : null);
    }

    private static SignalContribution Contribution(PreparedFeatures f, string provider, decimal? value,
        decimal weight, ModelScore weighted, FusionScoringPolicy policy, long? rowId, string? path)
    {
        var source = f.Providers.Single(x => x.Code == provider);
        decimal? numerator = weighted.Score.HasValue ? 100m * weight * value : null;
        var points = numerator / weighted.Denominator;
        var signal = provider switch { "NVD" => "C", "EPSS" => "E", "CISA_KEV" => "K",
            _ => throw new ArgumentOutOfRangeException(nameof(provider)) };
        return new SignalContribution(signal, source.State, value, weight,
            weight / weighted.Denominator, numerator, points,
            points.HasValue ? Math.Round(points.Value, policy.Scale, policy.Rounding) : null,
            source.RepresentativeId, rowId, path);
    }
}
