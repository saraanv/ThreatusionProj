using System.Collections.Immutable;
using ThreatusionProj.Application.Common.Validation;

namespace ThreatusionProj.Application.Fusion;

public enum FusionMode { Observed, Reconstruction }
public enum Availability { Missing, Unknown, Unavailable, Invalid, Stale, Conflicting, Valid }
public enum Disposition { Selected, Alternate, Excluded, Disputed }
public enum Integrity { Valid, Missing, Malformed, Mismatch }

public sealed record FusionRequest
{
    public string CveId { get; }
    public DateTimeOffset Cutoff { get; }
    public FusionMode Mode { get; }

    public FusionRequest(string cveId, DateTimeOffset cutoff, FusionMode mode)
    {
        CveId = cveId?.Trim().ToUpperInvariant() ?? "";
        if (!CveIdValidator.IsValid(CveId)) throw new ArgumentException("Invalid CVE.", nameof(cveId));
        if (cutoff.Offset != TimeSpan.Zero) throw new ArgumentException("UTC required.", nameof(cutoff));
        if (!Enum.IsDefined(mode)) throw new ArgumentOutOfRangeException(nameof(mode));
        Cutoff = Microseconds(cutoff);
        Mode = mode;
    }

    public static DateTimeOffset Microseconds(DateTimeOffset time)
    {
        return new DateTimeOffset(time.UtcTicks - time.UtcTicks % 10, TimeSpan.Zero);
    }
}

public sealed record FreshnessPolicy(int EpssDays = 7, int NvdReviewDays = 90, int KevReviewDays = 90);

public static class FusionLimits
{
    public const int Records = 2048;
    public const int Payload = 4_000_000;
    public const int Total = 16_000_000;
    public const int Metrics = 8192;

    public static void Check(IEnumerable<int> lengths)
    {
        int count = 0, total = 0;
        foreach (var size in lengths)
        {
            if (++count > Records || size > Payload || (total += size) > Total)
                throw new InvalidDataException("FusionEvidenceLimitExceeded");
        }
    }
}

public sealed record Metric(string Path, string? Version, string? Type, string? Contributor,
    decimal? BaseScore, string? Severity, string? Vector);

public sealed record StoredMetric(long RecordId, long Id, Metric Value);
public sealed record StoredSnapshot(long RecordId, long Id, DateTimeOffset? Modified);
public sealed record StoredEpss(long RecordId, long Id, string CveId, DateOnly Date, decimal Score, decimal Percentile);

public sealed record EvidenceCandidate(long RecordId, int SourceId, string Code, string ExternalId,
    DateTimeOffset RetrievedAtUtc, string PayloadJson, string? PayloadHash,
    int? VulnerabilityId = null, string? LinkedCve = null, bool Deleted = false)
{
    public ImmutableArray<StoredMetric> Metrics { get; init; } = [];
    public StoredSnapshot? Snapshot { get; init; }
    public StoredEpss? Epss { get; init; }
}

public sealed record FusionInput(FusionRequest Request, ImmutableArray<EvidenceCandidate> Records);

public sealed record MetricChoice(Metric Raw, long? RowId, string? Reason, StoredMetric? Mismatch = null);
public sealed record Probability(decimal Score, decimal Percentile, long? RowId,
    string ScorePath = "$.epss", string PercentilePath = "$.percentile", string DatePath = "$.date");
public sealed record Listing(string CveId, DateOnly DateAdded, string? Vendor, string? Product,
    string? Ransomware, string DatePath = "$.dateAdded", string IdentityPath = "$.cveID",
    string VendorPath = "$.vendorProject", string ProductPath = "$.product",
    string RansomwarePath = "$.knownRansomwareCampaignUse");

public sealed record CandidateDecision(long RecordId, int SourceId, string Code, string ExternalId,
    DateTimeOffset RetrievedAtUtc, string? PayloadHash, string ComputedHash, Integrity Integrity,
    TimeSpan RetrievalAge, string Extractor)
{
    public bool Parsed { get; init; }
    public bool TemporalEligible { get; init; }
    public bool? Normalized { get; init; }
    public DateTimeOffset? Published { get; init; }
    public DateTimeOffset? EffectiveAtUtc { get; init; }
    public DateOnly? EffectiveDate { get; init; }
    public TimeSpan? EffectiveAge { get; init; }
    public int? EffectiveAgeDays { get; init; }
    public ImmutableArray<MetricChoice> Metrics { get; init; } = [];
    public MetricChoice? Cvss { get; init; }
    public Probability? Epss { get; init; }
    public Listing? Kev { get; init; }
    public StoredEpss? EpssMismatch { get; init; }
    public StoredSnapshot? Snapshot { get; init; }
    public Availability State { get; init; } = Availability.Invalid;
    public Disposition Disposition { get; init; } = Disposition.Excluded;
    public ImmutableArray<string> Reasons { get; init; } = [];

    internal CandidateDecision Flag(string reason)
    {
        return this with { Reasons = [.. Reasons.Append(reason).Distinct().Order(StringComparer.Ordinal)] };
    }
}

public sealed record ProviderFeature(string Code, int RecordCount, Availability State, bool Eligible,
    long? RepresentativeId, ImmutableArray<string> Reasons);

public sealed record PreparedFeatures(FusionRequest Request, FreshnessPolicy Policy,
    MetricChoice? Cvss, decimal? C, Probability? Epss, DateOnly? ScoreDate, decimal? E,
    bool? ListedByCutoff, DateOnly? ListingDate, int ContinuousCoverage,
    ImmutableArray<ProviderFeature> Providers, ImmutableArray<CandidateDecision> Candidates,
    ImmutableArray<string> Limitations);
