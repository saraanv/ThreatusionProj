using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ThreatusionProj.Application.DTOs.Epss;

namespace ThreatusionProj.Application.Fusion;

internal static class FusionExtractor
{
    internal static CandidateDecision Extract(FusionRequest request, EvidenceCandidate row, FreshnessPolicy policy,
        CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var observed = request.Mode == FusionMode.Observed;
        var retrieved = FusionRequest.Microseconds(row.RetrievedAtUtc);
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(row.PayloadJson)));
        var integrity = row.PayloadHash switch
        {
            null or "" => Integrity.Missing,
            var value when value.Length != 64 || !value.All(char.IsAsciiHexDigitUpper) => Integrity.Malformed,
            var value when value != hash => Integrity.Mismatch,
            _ => Integrity.Valid
        };
        var item = new CandidateDecision(row.RecordId, row.SourceId, row.Code, row.ExternalId, retrieved,
            row.PayloadHash, hash, integrity, request.Cutoff - retrieved,
            observed && row.Code != "CISA_KEV" ? "paired-v1" : "raw-v1");
        if (integrity != Integrity.Valid) return item.Flag("Hash" + integrity);
        if (row.ExternalId != request.CveId || row.RecordId <= 0) return item.Flag("ExternalIdentityMismatch");
        if (row.SourceId <= 0 || row.Code is not ("EPSS" or "NVD" or "CISA_KEV"))
            return item.Flag("ProviderMismatch");
        if (observed && row.VulnerabilityId.HasValue && row.LinkedCve != request.CveId)
            return item.Flag("LinkMismatch");
        if (observed && row.Code == "NVD" && row.Deleted)
            return item.Flag("DeletedNvd") with { State = Availability.Unavailable };
        if (observed && ((row.Code != "EPSS" && row.Epss != null) ||
            (row.Code != "NVD" && (row.Snapshot != null || !row.Metrics.IsDefaultOrEmpty))))
            return item.Flag("ChildProviderMismatch") with { State = Availability.Conflicting, Disposition = Disposition.Disputed };

        try
        {
            using var document = JsonDocument.Parse(row.PayloadJson);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || root.TryGetProperty("vulnerabilities", out _) ||
                !UniqueFields(root, token)) return item.Flag("UnsupportedSchema");
            var key = row.Code switch { "NVD" => "id", "EPSS" => "cve", _ => "cveID" };
            if (Text(root, key) is not { } id) return item.Flag("UnsupportedSchema");
            if (!string.Equals(id, request.CveId, StringComparison.OrdinalIgnoreCase))
                return item.Flag("RawIdentityMismatch");
            item = item with { Parsed = true };
            if (row.Code == "NVD")
            {
                if (Stamp(root, "lastModified") is not { } modified || Stamp(root, "published") is not { } published)
                    return item.Flag("MissingOrInvalidChronology");
                item = item with { Published = published, EffectiveAtUtc = modified, EffectiveAge = request.Cutoff - modified };
                if (modified < published || modified > request.Cutoff || modified > retrieved)
                    return item.Flag("InvalidChronology");
                if (item.RetrievalAge.TotalDays > policy.NvdReviewDays) item = item.Flag("OldRetrieval");
                return NvdMetrics.Read(root, item with { TemporalEligible = true }, observed ? row : null, token);
            }

            var epss = row.Code == "EPSS";
            if (!EpssObservation.TryDate(Text(root, epss ? "date" : "dateAdded"), out var date))
                return item.Flag("MissingOrInvalidChronology");
            int days = DateOnly.FromDateTime(request.Cutoff.UtcDateTime).DayNumber - date.DayNumber;
            item = item with { EffectiveDate = date, EffectiveAgeDays = days };
            if (days < 0 || date > DateOnly.FromDateTime(retrieved.UtcDateTime))
                return item.Flag("InvalidChronology");
            item = item with { TemporalEligible = true };
            if (epss)
            {
                if (days > policy.EpssDays) item = item.Flag("StaleEpss");
                return ReadEpss(root, item, observed ? row : null);
            }

            if (item.RetrievalAge.TotalDays > policy.KevReviewDays) item = item.Flag("OldRetrieval");
            return item with
            {
                Kev = new Listing(request.CveId, date, Text(root, "vendorProject"), Text(root, "product"),
                    Text(root, "knownRansomwareCampaignUse")),
                State = Availability.Valid
            };
        }
        catch (JsonException)
        {
            return item.Flag("InvalidJson") with { Parsed = false };
        }
        catch (InvalidOperationException)
        {
            // System.Text.Json rejects malformed escaped UTF-16 strings on access.
            return item.Flag("UnsupportedSchema") with { Parsed = false };
        }
    }

    private static CandidateDecision ReadEpss(JsonElement root, CandidateDecision item, EvidenceCandidate? observed)
    {
        if (!root.TryGetProperty("epss", out _) || !root.TryGetProperty("percentile", out _))
            return item.Flag("UnsupportedSchema") with { Parsed = false };
        EpssObservation raw;
        try
        {
            raw = new EpssObservation(root, item.ExternalId, item.EffectiveDate);
        }
        catch (JsonException)
        {
            return item.Flag("InvalidProbability");
        }
        var typed = observed?.Epss;
        item = item with { Epss = new Probability(raw.EpssScore, raw.Percentile, typed?.Id) };
        if (observed != null)
        {
            item = item with { Normalized = typed != null };
            if (typed == null) return item.Flag("MissingNormalization") with { State = Availability.Unavailable };
            if (typed.RecordId != item.RecordId || typed.CveId != item.ExternalId)
                return item.Flag("ChildIdentityMismatch") with { State = Availability.Conflicting, EpssMismatch = typed };
            if (typed.Date != raw.ScoreDate || typed.Score != raw.EpssScore || typed.Percentile != raw.Percentile)
                return item.Flag("EpssMismatch") with { State = Availability.Conflicting, EpssMismatch = typed };
        }
        return item with { State = item.Reasons.Contains("StaleEpss") ? Availability.Stale : Availability.Valid };
    }

    private static bool UniqueFields(JsonElement element, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var child in element.EnumerateArray())
                if (!UniqueFields(child, token)) return false;
        }
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject())
                if (!names.Add(property.Name) || !UniqueFields(property.Value, token)) return false;
        }
        return true;
    }

    internal static string? Text(JsonElement element, string key)
    {
        if (element.ValueKind != JsonValueKind.Object || !element.TryGetProperty(key, out var value) ||
            value.ValueKind != JsonValueKind.String) return null;
        var text = value.GetString();
        return string.IsNullOrWhiteSpace(text) ? null : text;
    }

    private static DateTimeOffset? Stamp(JsonElement root, string key)
    {
        if (Text(root, key) is not { Length: >= 16 } || !root.GetProperty(key).TryGetDateTime(out var date))
            return null;
        var time = date.Kind == DateTimeKind.Unspecified
            ? new DateTimeOffset(date, TimeSpan.Zero)
            : root.GetProperty(key).GetDateTimeOffset();
        return FusionRequest.Microseconds(time);
    }
}
