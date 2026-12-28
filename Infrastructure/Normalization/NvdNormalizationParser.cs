using System.Text.Json;
using ThreatusionProj.Application.Normalization;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Infrastructure.Normalization;

public sealed class NvdNormalizationParser : EvidenceParser
{
    public override string Code => "NVD";

    private protected override void Extract(EvidenceField root, long id, List<object> rows)
    {
        if (root["lastModified"].Timestamp() is { } time)
            rows.Add(new VulnerabilitySnapshotMetadata { SourceRecordId = id, LastModifiedUtc = time });
        foreach (var group in root["weaknesses"].Items())
            foreach (var item in group["description"].Items())
                Weakness(rows, id, item, group["source"].Text(), group["type"].Text(), item["lang"].Text());
        foreach (var group in root["cveTags"].Items())
            foreach (var tag in group["tags"].Items(true))
                if (tag.Text() is { } name)
                    rows.Add(new VulnerabilityCveTag
                    {
                        SourceRecordId = id, EvidencePath = tag.Path, Tag = name,
                        Contributor = group["sourceIdentifier"].Text() ?? group["source"].Text()
                    });
        References(root, id, rows);
        foreach (var group in root["configurations"].Items()) CpeReader.Read(group, id, rows);
        foreach (var group in root["affected"].Items())
            foreach (var product in group["affectedData"].Items())
                Product(product, group["source"].Text(), id, rows);
        var metrics = root["metrics"];
        if (metrics.Missing) return;
        if (metrics.Value.ValueKind != JsonValueKind.Object) { metrics.Warn("Expected an object."); return; }
        foreach (var property in metrics.Value.EnumerateObject())
        {
            var version = property.Name switch
            {
                "cvssMetricV2" => "2.0", "cvssMetricV30" => "3.0",
                "cvssMetricV31" => "3.1", "cvssMetricV40" => "4.0", _ => null
            };
            if (version != null)
                foreach (var item in metrics[property.Name].Items()) Metric(item, version, id, rows);
            else if (property.Name.StartsWith("cvss", StringComparison.Ordinal))
                metrics.Warn("Unsupported CVSS family.");
        }
        foreach (var item in metrics["ssvcV203"].Items()) Ssvc(item, id, rows);
    }

    private static void Metric(EvidenceField item, string version, long id, List<object> rows)
    {
        var data = item["cvssData"];
        if (data.Value.ValueKind != JsonValueKind.Object ||
            (data["version"].Text() is { } actual && actual != version))
        {
            item.Warn("Missing CVSS data or incompatible version.");
            return;
        }
        var supplemental = new SortedDictionary<string, JsonElement>(StringComparer.Ordinal);
        if (version == "4.0")
            foreach (var property in data.Value.EnumerateObject())
                if (property.Name is "safety" or "Safety" or "Automatable" or "automatable" or "Recovery" or "recovery" or "valueDensity"
                    or "vulnerabilityResponseEffort" or "providerUrgency" or "supplementalMetrics")
                    supplemental[property.Name] = property.Value;
        rows.Add(new VulnerabilityCvssMetric
        {
            SourceRecordId = id, EvidencePath = item.Path, Version = version,
            Contributor = item["source"].Text(), MetricType = item["type"].Text(),
            BaseScore = data["baseScore"].Score(),
            BaseSeverity = data["baseSeverity"].Text() ?? item["baseSeverity"].Text(),
            ExploitabilityScore = item["exploitabilityScore"].Score() ?? data["exploitabilityScore"].Score(),
            ImpactScore = item["impactScore"].Score() ?? data["impactScore"].Score(),
            VectorString = data["vectorString"].Text(),
            AttackVector = data["attackVector"].Text(),
            AttackComplexity = data["attackComplexity"].Text(),
            PrivilegesRequired = data["privilegesRequired"].Text(),
            UserInteraction = data["userInteraction"].Text(),
            Scope = data["scope"].Text(),
            ConfidentialityImpact = data["confidentialityImpact"].Text(),
            IntegrityImpact = data["integrityImpact"].Text(),
            AvailabilityImpact = data["availabilityImpact"].Text(),
            AccessVector = data["accessVector"].Text(),
            AccessComplexity = data["accessComplexity"].Text(),
            Authentication = data["authentication"].Text(),
            AttackRequirements = data["attackRequirements"].Text(),
            VulnerableSystemConfidentialityImpact = data["vulnConfidentialityImpact"].Text() ?? data["vulnerableSystemConfidentialityImpact"].Text(),
            VulnerableSystemIntegrityImpact = data["vulnIntegrityImpact"].Text() ?? data["vulnerableSystemIntegrityImpact"].Text(),
            VulnerableSystemAvailabilityImpact = data["vulnAvailabilityImpact"].Text() ?? data["vulnerableSystemAvailabilityImpact"].Text(),
            SubsequentSystemConfidentialityImpact = data["subConfidentialityImpact"].Text() ?? data["subsequentSystemConfidentialityImpact"].Text(),
            SubsequentSystemIntegrityImpact = data["subIntegrityImpact"].Text() ?? data["subsequentSystemIntegrityImpact"].Text(),
            SubsequentSystemAvailabilityImpact = data["subAvailabilityImpact"].Text() ?? data["subsequentSystemAvailabilityImpact"].Text(),
            SupplementalMetrics = supplemental.Count == 0 ? null : JsonSerializer.Serialize(supplemental)
        });
    }

    private static string? SsvcValue(EvidenceField data, EvidenceField[] options, string key, string label)
    {
        var values = new HashSet<string>(StringComparer.Ordinal);
        void Collect(EvidenceField field)
        {
            var value = field.Text();
            if (value == null) return;
            if (value.Length > 100 || value.Contains('\0'))
            {
                field.Warn("Invalid SSVC option text.");
                return;
            }
            if (!values.Add(value)) field.Warn("Duplicate SSVC option.");
        }

        Collect(data[key]);
        foreach (var option in options)
        {
            Collect(option[key]);
            Collect(option[label]);
        }
        if (values.Count <= 1) return values.SingleOrDefault();
        data.Warn($"Conflicting SSVC values for {key}. Field left unset.");
        return null;
    }

    private static void Ssvc(EvidenceField item, long id, List<object> rows)
    {
        var data = item["ssvcData"];
        if (data.Missing) data = item;
        if (data.Value.ValueKind != JsonValueKind.Object)
        {
            item.Warn("Invalid SSVC data.");
            return;
        }
        var options = data["options"].Items().ToArray();
        var row = new VulnerabilitySsvcAssessment
        {
            SourceRecordId = id, EvidencePath = item.Path, Contributor = item["source"].Text(),
            AssessmentVersion = data["version"].Text(), AssessedAtUtc = data["timestamp"].Timestamp(),
            Role = data["role"].Text(),
            Exploitation = SsvcValue(data, options, "exploitation", "Exploitation"),
            Automatable = SsvcValue(data, options, "automatable", "Automatable"),
            TechnicalImpact = SsvcValue(data, options, "technicalImpact", "Technical Impact")
        };
        if (row.AssessmentVersion == null && row.AssessedAtUtc == null && row.Role == null &&
            row.Exploitation == null && row.Automatable == null && row.TechnicalImpact == null)
            item.Warn("No supported SSVC fields.");
        else rows.Add(row);
    }

    private static void References(EvidenceField root, long id, List<object> rows)
    {
        var seen = new Dictionary<(string, string?), VulnerabilityReference>();
        var tags = new HashSet<(VulnerabilityReference, string)>();
        foreach (var entry in root["references"].Items())
        {
            var url = entry["url"].Text();
            if (url == null) { entry.Warn("Missing URL."); continue; }
            var source = entry["source"].Text();
            if (!seen.TryGetValue((url, source), out var reference))
            {
                reference = new VulnerabilityReference { SourceRecordId = id, Url = url, Contributor = source };
                seen.Add((url, source), reference);
                rows.Add(reference);
            }
            foreach (var tag in entry["tags"].Items(true))
                if (tag.Text() is { } value && tags.Add((reference, value)))
                    rows.Add(new VulnerabilityReferenceTag { Reference = reference, Tag = value });
        }
    }

    private static void Product(EvidenceField field, string? source, long id, List<object> rows)
    {
        var product = new VulnerabilityAffectedProduct
        {
            SourceRecordId = id, EvidencePath = field.Path, Contributor = source,
            Vendor = field["vendor"].Text(), Product = field["product"].Text(),
            PackageName = field["packageName"].Text(), CollectionUrl = field["collectionURL"].Text()
                ?? field["collectionUrl"].Text(), DefaultStatus = field["defaultStatus"].Text()
        };
        if (product.Vendor == null && product.Product == null && product.PackageName == null &&
            product.CollectionUrl == null && product.DefaultStatus == null && field["versions"].Missing)
        {
            field.Warn("No supported product fields.");
            return;
        }
        rows.Add(product);
        foreach (var entry in field["versions"].Items())
        {
            var version = new VulnerabilityAffectedVersion
            {
                AffectedProduct = product, EvidencePath = entry.Path,
                Version = entry["version"].Text(), VersionType = entry["versionType"].Text(),
                LessThan = entry["lessThan"].Text(), LessThanOrEqual = entry["lessThanOrEqual"].Text(),
                Status = entry["status"].Text()
            };
            rows.Add(version);
            foreach (var change in entry["changes"].Items())
                rows.Add(new VulnerabilityAffectedVersionChange
                {
                    AffectedVersion = version, EvidencePath = change.Path,
                    AtVersion = change["at"].Text(), Status = change["status"].Text()
                });
        }
    }
}
