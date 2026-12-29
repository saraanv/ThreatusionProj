using System.Collections.Immutable;

namespace ThreatusionProj.Application.Fusion;

public static class FusionPreparer
{
    public static PreparedFeatures Prepare(FusionInput input, FreshnessPolicy policy, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (policy.EpssDays < 0 || policy.NvdReviewDays < 0 || policy.KevReviewDays < 0)
            throw new ArgumentOutOfRangeException(nameof(policy));
        var request = input.Request;
        var rows = input.Records.Where(x => FusionRequest.Microseconds(x.RetrievedAtUtc) <= request.Cutoff)
            .Take(FusionLimits.Records + 1).ToArray();
        FusionLimits.Check(rows.Select(x => x.PayloadJson.Length));
        var decisions = new SortedDictionary<long, CandidateDecision>();
        foreach (var row in rows)
        {
            var decision = FusionExtractor.Extract(request, row, policy, token);
            if (!decisions.TryAdd(row.RecordId, decision)) throw new InvalidDataException("DuplicateRecordId");
        }

        var providers = ImmutableArray.CreateBuilder<ProviderFeature>();
        var nvd = Select("NVD", decisions, providers);
        var epss = Select("EPSS", decisions, providers);
        var kev = Select("CISA_KEV", decisions, providers);
        decimal? c = nvd?.State == Availability.Valid ? nvd.Cvss?.Raw.BaseScore / 10m : null;
        decimal? e = epss?.State == Availability.Valid ? epss.Epss?.Score : null;
        token.ThrowIfCancellationRequested();
        return new PreparedFeatures(request, policy, nvd?.Cvss, c, epss?.Epss, epss?.EffectiveDate, e,
            kev?.Kev != null ? true : null, kev?.State == Availability.Valid ? kev.EffectiveDate : null,
            (c.HasValue ? 1 : 0) + (e.HasValue ? 1 : 0), providers.ToImmutable(), [.. decisions.Values],
            request.Mode == FusionMode.Reconstruction
                ? ["ApproximateRetrieval", "HistoricalVisibilityUnknown", "MutableStateIgnored"] : []);
    }

    private static CandidateDecision? Select(string code, SortedDictionary<long, CandidateDecision> decisions,
        ImmutableArray<ProviderFeature>.Builder providers)
    {
        var all = decisions.Values.Where(x => x.Code == code).ToArray();
        var ordered = all.Where(x => x.TemporalEligible)
            .OrderByDescending(x => x.EffectiveAtUtc)
            .ThenByDescending(x => code == "EPSS" ? x.EffectiveDate : null)
            .ThenByDescending(x => x.RetrievedAtUtc).ThenByDescending(x => x.RecordId).ToArray();
        if (ordered.Length == 0)
        {
            var state = all.Length == 0 ? (code == "CISA_KEV" ? Availability.Unknown : Availability.Missing)
                : all.All(x => x.State == Availability.Unavailable) ? Availability.Unavailable : Availability.Invalid;
            providers.Add(new ProviderFeature(code, all.Length, state, false, null,
                all.Length == 0 ? ["NoLocalEvidence"] : ["NoAdmissibleObservation"]));
            return null;
        }

        var winner = ordered[0];
        var peers = ordered.Where(x => code switch
        {
            "NVD" => x.EffectiveAtUtc == winner.EffectiveAtUtc,
            "EPSS" => x.EffectiveDate == winner.EffectiveDate && x.RetrievedAtUtc == winner.RetrievedAtUtc,
            _ => true
        }).ToArray();
        var conflict = code switch
        {
            "EPSS" when peers.Any(x => x.Epss?.Score != winner.Epss?.Score ||
                x.Epss?.Percentile != winner.Epss?.Percentile) => "SimultaneousEpssConflict",
            "NVD" when IncompatibleRevisions(winner, peers) => "RevisionConflict",
            "CISA_KEV" when peers.Any(x => x.EffectiveDate != winner.EffectiveDate) => "ListingDateConflict",
            _ => null
        };
        var affected = peers.Select(x => x.RecordId).ToHashSet();
        foreach (var candidate in ordered)
        {
            var item = candidate;
            if (conflict != null && affected.Contains(item.RecordId))
                item = item.Flag(conflict) with { State = Availability.Conflicting };
            var disposition = item.State switch
            {
                Availability.Conflicting => Disposition.Disputed,
                Availability.Valid when item.RecordId == winner.RecordId => Disposition.Selected,
                Availability.Valid => Disposition.Alternate,
                _ => Disposition.Excluded
            };
            if (disposition == Disposition.Alternate) item = item.Flag("LowerPrecedence");
            decisions[item.RecordId] = item with { Disposition = disposition };
        }

        winner = decisions[winner.RecordId];
        providers.Add(new ProviderFeature(code, all.Length, winner.State,
            winner.State == Availability.Valid || winner.Kev != null, winner.RecordId, winner.Reasons));
        return winner;
    }

    private static bool IncompatibleRevisions(CandidateDecision winner, CandidateDecision[] peers)
    {
        if (peers.Length < 2) return false;
        var metrics = ComparableMetrics(winner).ToArray();
        return peers.Skip(1).Any(x => x.Published != winner.Published ||
            !ComparableMetrics(x).SequenceEqual(metrics));
    }

    // Provider array positions are provenance, not a substantive difference between revisions.
    private static IEnumerable<Metric> ComparableMetrics(CandidateDecision item)
    {
        return item.Metrics.Select(x => x.Raw with { Path = "" })
            .OrderBy(x => x.Version, StringComparer.Ordinal)
            .ThenBy(x => x.Type, StringComparer.Ordinal)
            .ThenBy(x => x.Contributor, StringComparer.Ordinal)
            .ThenBy(x => x.BaseScore)
            .ThenBy(x => x.Severity, StringComparer.Ordinal)
            .ThenBy(x => x.Vector, StringComparer.Ordinal);
    }
}
