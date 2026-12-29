using System.Text.Json;
using System.Globalization;
using static ThreatusionProj.Application.Fusion.FusionExtractor;

namespace ThreatusionProj.Application.Fusion;

internal static class NvdMetrics
{
    internal static CandidateDecision Read(JsonElement root, CandidateDecision item,
        EvidenceCandidate? observed, CancellationToken token)
    {
        var stored = observed == null || observed.Metrics.IsDefault ? [] : observed.Metrics;
        var snapshot = observed?.Snapshot;
        item = item with { Normalized = observed == null ? null : stored.Length > 0, Snapshot = snapshot };
        var typed = stored.ToLookup(x => x.Value.Path, StringComparer.Ordinal);
        var choices = new List<MetricChoice>();
        if (root.TryGetProperty("metrics", out var metrics))
        {
            if (metrics.ValueKind != JsonValueKind.Object) return item.Flag("UnsupportedSchema");
            foreach (var group in metrics.EnumerateObject().OrderBy(x => x.Name, StringComparer.Ordinal))
            {
                var version = group.Name switch
                {
                    "cvssMetricV40" => "4.0", "cvssMetricV31" => "3.1",
                    "cvssMetricV30" => "3.0", "cvssMetricV2" => "2.0", _ => null
                };
                if (version == null)
                {
                    if (group.Name.StartsWith("cvss", StringComparison.Ordinal)) item = item.Flag("UnsupportedVersion");
                    continue;
                }
                if (group.Value.ValueKind != JsonValueKind.Array)
                {
                    item = item.Flag("UnsupportedSchema");
                    continue;
                }
                int index = 0;
                foreach (var entry in group.Value.EnumerateArray())
                {
                    token.ThrowIfCancellationRequested();
                    if (choices.Count >= FusionLimits.Metrics) throw new InvalidDataException("FusionMetricLimitExceeded");
                    var path = "$.metrics." + group.Name + "[" + (index++).ToString(CultureInfo.InvariantCulture) + "]";
                    var choice = Parse(entry, path, version);
                    if (observed != null && choice.Reason == null)
                    {
                        var rows = typed[path];
                        var match = rows.FirstOrDefault();
                        choice = match == null ? choice with { Reason = "MissingNormalization" }
                            : choice with { RowId = match.Id };
                        if (match != null && (match.RecordId != item.RecordId || match.Value != choice.Raw ||
                            rows.Skip(1).Any()))
                            choice = choice with { Reason = "MetricMismatch", Mismatch = match };
                    }
                    choices.Add(choice);
                }
            }
        }

        var ranked = choices.OrderByDescending(x => x.Raw.Version, StringComparer.Ordinal)
            .ThenBy(x => x.Raw.Type switch { "Primary" => 0, "Secondary" => 1, _ => 2 })
            .ThenBy(x => x.Raw.Contributor, StringComparer.Ordinal)
            .ThenBy(x => x.Raw.Path, StringComparer.Ordinal).ToArray();
        item = item with { Metrics = [.. ranked] };
        foreach (var reason in ranked.Select(x => x.Reason).OfType<string>().Distinct()) item = item.Flag(reason);
        var paths = ranked.Select(x => x.Raw.Path).ToHashSet(StringComparer.Ordinal);
        if (stored.Any(x => x.RecordId != item.RecordId) || (snapshot != null && snapshot.RecordId != item.RecordId))
            return item.Flag("ChildIdentityMismatch") with { State = Availability.Conflicting };
        if (stored.Any(x => !paths.Contains(x.Value.Path)) || item.Reasons.Contains("MetricMismatch"))
            return item.Flag("MetricMismatch") with { State = Availability.Conflicting };
        if (snapshot != null && (snapshot.Modified == null ||
            FusionRequest.Microseconds(snapshot.Modified.Value) != item.EffectiveAtUtc))
            return item.Flag("SnapshotMismatch") with { State = Availability.Conflicting };

        var valid = ranked.Where(x => x.Reason == null || x.Reason == "MissingNormalization").ToArray();
        if (valid.Length == 0)
            return ranked.Length == 0 && !item.Reasons.Contains("UnsupportedSchema")
                ? item.Flag("NoCvss") with { State = Availability.Missing }
                : item.Flag("InvalidCvss");
        var first = valid[0];
        var peers = valid.Where(x => x.Raw.Version == first.Raw.Version && x.Raw.Type == first.Raw.Type).ToArray();
        if (peers.Any(x => x.Raw.BaseScore != first.Raw.BaseScore))
        {
            var tied = peers.ToHashSet();
            return item.Flag("EqualAuthorityConflict") with
            {
                State = Availability.Conflicting,
                Metrics = [.. ranked.Select(x => tied.Contains(x) && x.Reason == null
                    ? x with { Reason = "EqualAuthorityConflict" } : x)]
            };
        }
        if (peers.Any(x => x.Reason != null))
            return item with { State = Availability.Unavailable, Normalized = false, Cvss = first };
        return item with
        {
            Cvss = first,
            State = Availability.Valid,
            Metrics = [.. ranked.Select(x => x != first && x.Reason == null
                ? x with { Reason = "LowerMetricPrecedence" } : x)]
        };
    }

    private static MetricChoice Parse(JsonElement entry, string path, string version)
    {
        JsonElement data = default;
        if (entry.ValueKind == JsonValueKind.Object) entry.TryGetProperty("cvssData", out data);
        decimal? score = null;
        if (data.ValueKind == JsonValueKind.Object && data.TryGetProperty("baseScore", out var value) &&
            value.ValueKind == JsonValueKind.Number && value.TryGetDecimal(out var number))
        {
            if (number != 0 || !value.GetRawText().Split('e', 'E')[0].Any(c => c is >= '1' and <= '9'))
                score = number;
        }
        var metric = new Metric(path, version, Text(entry, "type"), Text(entry, "source"), score,
            Text(data, "baseSeverity") ?? Text(entry, "baseSeverity"), Text(data, "vectorString"));
        string? reason = null;
        if (data.ValueKind != JsonValueKind.Object ||
            (data.TryGetProperty("version", out _) && Text(data, "version") != version))
            reason = "InvalidMetricSchema";
        else if (metric.Type is not (null or "Primary" or "Secondary")) reason = "InvalidMetricType";
        else if (score is null or < 0 or > 10 || decimal.Round(score.Value, 2) != score)
            reason = "InvalidBaseScore";
        return new MetricChoice(metric, null, reason);
    }
}
