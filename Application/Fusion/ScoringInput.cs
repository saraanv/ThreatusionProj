namespace ThreatusionProj.Application.Fusion;

internal static class ScoringInput
{
    internal static PreparedFeatures Validate(PreparedFeatures f, FusionScoringPolicy policy, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(f);
        Require(f.Request != null && f.Policy == policy.Freshness && f.C is not (< 0 or > 1)
            && f.E is not (< 0 or > 1) && f.ListedByCutoff != false &&
            f.ContinuousCoverage == (f.C.HasValue ? 1 : 0) + (f.E.HasValue ? 1 : 0));
        Require(!f.Providers.IsDefault && f.Providers.Length == 3 && !f.Candidates.IsDefault &&
            !f.Limitations.IsDefault && f.Candidates.Length <= FusionLimits.Records);
        var ids = new HashSet<long>();
        foreach (var x in f.Candidates)
        {
            token.ThrowIfCancellationRequested();
            Require(ids.Add(x.RecordId) && x.RetrievedAtUtc <= f.Request!.Cutoff &&
                x.RetrievalAge == f.Request.Cutoff - x.RetrievedAtUtc && !x.Reasons.IsDefault && !x.Metrics.IsDefault);
            if (x.Disposition == Disposition.Selected || x.Kev != null)
            {
                Require(x.Extractor == (f.Request!.Mode == FusionMode.Observed && x.Code != "CISA_KEV"
                    ? "paired-v1" : "raw-v1"));
                Require(x.Code is "NVD" or "EPSS" or "CISA_KEV" && x.SourceId > 0 && x.RecordId > 0 &&
                    x.ExternalId == f.Request!.CveId && x.Parsed && x.TemporalEligible &&
                    x.Integrity == Integrity.Valid && x.PayloadHash == x.ComputedHash &&
                    x.PayloadHash is { Length: 64 } && x.PayloadHash.All(char.IsAsciiHexDigitUpper));
                if (x.Kev != null)
                    Require(x.Code == "CISA_KEV" && x.Kev.CveId == f.Request!.CveId &&
                        x.Kev.DateAdded == x.EffectiveDate && x.Kev.DateAdded <= DateOnly.FromDateTime(x.RetrievedAtUtc.UtcDateTime)
                        && !string.IsNullOrWhiteSpace(x.Kev.DatePath));
            }
        }

        CheckProvider(f, "NVD", f.C.HasValue);
        CheckProvider(f, "EPSS", f.E.HasValue);
        CheckProvider(f, "CISA_KEV", f.ListedByCutoff == true);
        return f with
        {
            Candidates = [.. f.Candidates.OrderBy(x => x.RecordId)],
            Providers = [.. f.Providers.OrderBy(x => x.Code, StringComparer.Ordinal)],
            Limitations = [.. f.Limitations.Order(StringComparer.Ordinal)]
        };
    }

    private static void CheckProvider(PreparedFeatures f, string code, bool eligible)
    {
        var p = f.Providers.FirstOrDefault(x => x.Code == code)
            ?? throw new ArgumentException("Missing provider summary.");
        var rows = f.Candidates.Where(x => x.Code == code).ToArray();
        var rep = rows.FirstOrDefault(x => x.RecordId == p.RepresentativeId);
        Require(p.RecordCount == rows.Length && p.Eligible == eligible && !p.Reasons.IsDefault &&
            (rep != null) == p.RepresentativeId.HasValue && (rep == null || rep.State == p.State) &&
            (rep != null || !rows.Any(x => x.TemporalEligible)) &&
            !rows.Any(x => x.Disposition == Disposition.Selected && (!eligible || x != rep)));
        if (code == "CISA_KEV")
        {
            var positives = rows.Where(x => x.Kev != null).ToArray();
            var dispute = positives.Select(x => x.EffectiveDate).Distinct().Count() > 1;
            Require(eligible == (positives.Length > 0) && f.ListingDate == (dispute ? null : rep?.EffectiveDate));
            if (eligible)
                Require(rep?.Kev != null && positives.All(x => dispute
                    ? x.State == Availability.Conflicting && x.Disposition == Disposition.Disputed &&
                        x.Reasons.Contains("ListingDateConflict")
                    : x.State == Availability.Valid && x.Disposition ==
                        (x == rep ? Disposition.Selected : Disposition.Alternate)));
            return;
        }

        Require((p.State == Availability.Valid) == eligible);
        if (code == "NVD") Require(f.Cvss == rep?.Cvss);
        else Require(f.Epss == rep?.Epss && f.ScoreDate == rep?.EffectiveDate);
        if (!eligible) return;
        var observed = f.Request.Mode == FusionMode.Observed;
        Require(rep is { Disposition: Disposition.Selected, EpssMismatch: null } &&
            (observed ? rep.Normalized == true : rep.Normalized == null));
        if (code == "NVD")
        {
            Require(f.Cvss is { Reason: null, Mismatch: null } metric && rep!.Metrics.Contains(metric)
                && !string.IsNullOrWhiteSpace(metric.Raw.Path) && (observed ? metric.RowId > 0 : metric.RowId == null)
                && (rep.Snapshot == null || (rep.Snapshot.RecordId == rep.RecordId &&
                    rep.Snapshot.Modified is { } time && FusionRequest.Microseconds(time) == rep.EffectiveAtUtc))
                && metric.Raw.BaseScore == f.C * 10m && decimal.Round(f.C!.Value, 3) == f.C
                && rep.Published <= rep.EffectiveAtUtc && rep.EffectiveAtUtc <= rep.RetrievedAtUtc);
        }
        else
        {
            Require(f.Epss != null && f.Epss.Score == f.E && decimal.Round(f.E!.Value, 10) == f.E &&
                f.Epss.Percentile is >= 0 and <= 1 && !string.IsNullOrWhiteSpace(f.Epss.ScorePath) &&
                (observed ? f.Epss.RowId > 0 : f.Epss.RowId == null) && f.ScoreDate is { } day &&
                day <= DateOnly.FromDateTime(rep!.RetrievedAtUtc.UtcDateTime) &&
                DateOnly.FromDateTime(f.Request.Cutoff.UtcDateTime).DayNumber - day.DayNumber <= f.Policy.EpssDays);
        }
    }

    private static void Require(bool valid)
    {
        if (!valid) throw new ArgumentException("Inconsistent prepared fusion evidence.");
    }
}
