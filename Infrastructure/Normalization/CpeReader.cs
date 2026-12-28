using System.Text.Json;
using ThreatusionProj.Application.Normalization;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Infrastructure.Normalization;

internal static class CpeReader
{
    internal static void Read(EvidenceField field, long id, List<object> rows)
    {
        var group = new VulnerabilityConfiguration
        {
            SourceRecordId = id, EvidencePath = field.Path,
            Operator = field["operator"].Text(), Negate = field["negate"].Flag()
        };
        rows.Add(group);
        foreach (var node in field["nodes"].Items()) Node(node, group, null, rows, 1);
    }

    private static void Node(EvidenceField field, VulnerabilityConfiguration group,
        VulnerabilityConfigurationNode? parent, List<object> rows, int depth)
    {
        if (depth > 20) throw new InvalidDataException();
        var node = new VulnerabilityConfigurationNode
        {
            Configuration = group, ParentNode = parent, EvidencePath = field.Path,
            Operator = field["operator"].Text(), Negate = field["negate"].Flag()
        };
        rows.Add(node);
        foreach (var match in field["cpeMatch"].Items())
        {
            var criteria = match["criteria"].Text();
            if (criteria == null) { match.Warn("Missing criteria."); continue; }
            var row = new VulnerabilityCpeMatch
            {
                ConfigurationNode = node, EvidencePath = match.Path, Criteria = criteria,
                MatchCriteriaId = match["matchCriteriaId"].Text(), Vulnerable = match["vulnerable"].Flag(),
                VersionStartIncluding = match["versionStartIncluding"].Text(),
                VersionStartExcluding = match["versionStartExcluding"].Text(),
                VersionEndIncluding = match["versionEndIncluding"].Text(),
                VersionEndExcluding = match["versionEndExcluding"].Text()
            };
            if (!Populate(row)) match.Warn("Unparsed CPE criteria retained.");
            rows.Add(row);
        }
        foreach (var key in new[] { "nodes", "children" })
            foreach (var child in field[key].Items()) Node(child, group, node, rows, depth + 1);
    }

    private static bool Populate(VulnerabilityCpeMatch row)
    {
        if (!row.Criteria.StartsWith("cpe:2.3:", StringComparison.Ordinal)) return false;
        var parts = new List<string>();
        var part = new System.Text.StringBuilder();
        bool escaped = false;
        foreach (char c in row.Criteria.AsSpan(8))
        {
            if (escaped)
            {
                if (c is '*' or '?' or '-') part.Append('\\');
                part.Append(c);
                escaped = false;
            }
            else if (c == '\\') escaped = true;
            else if (c == ':')
            {
                if (parts.Count >= 10) return false;
                parts.Add(part.ToString());
                part.Clear();
            }
            else part.Append(c);
        }
        parts.Add(part.ToString());
        if (escaped || parts.Count != 11 || parts.Any(string.IsNullOrEmpty)
            || parts[0] is not ("a" or "h" or "o" or "*" or "-")
            || parts[1].Length > 500 || parts[2].Length > 500) return false;
        row.Part = parts[0];
        row.Vendor = parts[1];
        row.Product = parts[2];
        row.Version = parts[3];
        row.Update = parts[4];
        row.Edition = parts[5];
        row.Language = parts[6];
        row.SoftwareEdition = parts[7];
        row.TargetSoftware = parts[8];
        row.TargetHardware = parts[9];
        row.Other = parts[10];
        return true;
    }
}
