using System.Collections.Immutable;

namespace ThreatusionProj.Application.Fusion;

internal static class EvidenceQualityEvaluator
{
    internal static EvidenceQuality Evaluate(PreparedFeatures f)
    {
        var flags = new HashSet<ScoringReason>();
        if (f.Request.Mode == FusionMode.Reconstruction)
            flags.Add(new("ApproximateReconstruction"));
        foreach (var limitation in f.Limitations) flags.Add(new("PreparationLimitation", null, limitation));
        foreach (var item in f.Candidates)
        {
            if (item.Integrity != Integrity.Valid) flags.Add(new("MaterialIntegrityIssue", item.RecordId));
            if (item.State == Availability.Conflicting || item.Disposition == Disposition.Disputed)
                flags.Add(new("MaterialEvidenceConflict", item.RecordId));
            if (item.State == Availability.Invalid) flags.Add(new("InvalidEvidence", item.RecordId));
            foreach (var code in item.Reasons.Concat(item.Metrics.Select(x => x.Reason).OfType<string>()))
                Map(code, item, flags);
        }
        foreach (var provider in f.Providers)
        {
            var rep = f.Candidates.FirstOrDefault(x => x.RecordId == provider.RepresentativeId);
            foreach (var code in provider.Reasons) Map(code, rep, flags);
        }
        if (f.ListedByCutoff == true && f.ContinuousCoverage < 2) flags.Add(new("IncompleteCoverageWithVerifiedKev"));
        var label = f.ContinuousCoverage < 2 && f.ListedByCutoff != true ? QualityLabel.Insufficient
            : flags.Count > 0 ? QualityLabel.Review : QualityLabel.Supported;
        return new EvidenceQuality(label, f.ContinuousCoverage,
            [.. f.Providers.Where(x => x.RecordCount > 0).Select(x => x.Code)],
            [.. f.Candidates.Where(x => x.Integrity != Integrity.Valid).Select(x => x.RecordId)],
            [.. f.Candidates.Where(x => x.TemporalEligible).Select(x => x.RecordId)],
            [.. f.Candidates.Where(x => x.Reasons.Contains("OldRetrieval") || x.Reasons.Contains("StaleEpss")).Select(x => x.RecordId)],
            [.. f.Candidates.Where(x => x.State == Availability.Conflicting || x.Disposition == Disposition.Disputed).Select(x => x.RecordId)],
            f.Limitations, Order(flags));
    }

    private static void Map(string code, CandidateDecision? item, HashSet<ScoringReason> flags)
    {
        var reason = code switch
        {
            "LowerPrecedence" or "LowerMetricPrecedence" or "NoLocalEvidence" or "NoCvss" => null,
            "OldRetrieval" or "StaleEpss" when item?.Disposition == Disposition.Alternate => null,
            "OldRetrieval" => "RetrievalReview",
            "StaleEpss" => "StaleEvidence",
            "HashMissing" or "HashMismatch" or "HashMalformed" => "MaterialIntegrityIssue",
            "ChildProviderMismatch" or "ChildIdentityMismatch" or "SnapshotMismatch" or "MetricMismatch" or
            "EpssMismatch" or "EqualAuthorityConflict" or "RevisionConflict" or "SimultaneousEpssConflict" or
            "ListingDateConflict" => "MaterialEvidenceConflict",
            "ExternalIdentityMismatch" or "RawIdentityMismatch" or "ProviderMismatch" or "LinkMismatch" => "IdentityIssue",
            "DeletedNvd" or "MissingNormalization" or "NoAdmissibleObservation" => "UnavailableEvidence",
            "InvalidJson" or "UnsupportedSchema" or "UnsupportedVersion" or "MissingOrInvalidChronology" or
            "InvalidChronology" or "InvalidMetricSchema" or "InvalidMetricType" or "InvalidBaseScore" or
            "InvalidCvss" or "InvalidProbability" => "InvalidEvidence",
            _ => "UnrecognizedLimitation"
        };
        if (reason != null) flags.Add(new(reason, item?.RecordId, code));
    }

    internal static ImmutableArray<ScoringReason> Order(IEnumerable<ScoringReason> reasons)
    {
        return [.. reasons.Distinct().OrderBy(x => x.Code, StringComparer.Ordinal)
            .ThenBy(x => x.SourceRecordId).ThenBy(x => x.Detail, StringComparer.Ordinal)];
    }
}
