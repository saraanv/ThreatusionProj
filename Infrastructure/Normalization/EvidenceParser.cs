using System.Text.Json;
using ThreatusionProj.Application.Normalization;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Infrastructure.Normalization;

public abstract class EvidenceParser : ISourceNormalizationParser
{
    public abstract string Code { get; }

    public NormalizationBatch Parse(SourceRecord record, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        if (record.PayloadJson.Length > 4_000_000) throw new InvalidDataException();
        using var document = JsonDocument.Parse(record.PayloadJson);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object) throw new JsonException();
        ValidateTree(root, token);
        var batch = new NormalizationBatch();
        var field = new EvidenceField(root, "$", batch, token);
        var identifier = field[Code == "NVD" ? "id" : "cveID"].Text();
        if (identifier != null && record.ExternalRecordId.Length > 0 &&
            !identifier.Equals(record.ExternalRecordId, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException();
        if (root.TryGetProperty("vulnerabilities", out _)) throw new InvalidDataException();
        Extract(field, record.Id, batch.Rows);
        token.ThrowIfCancellationRequested();
        return batch;
    }

    private static void ValidateTree(JsonElement element, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject())
            {
                if (!names.Add(property.Name)) throw new InvalidDataException();
                ValidateTree(property.Value, token);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray()) ValidateTree(item, token);
        }
    }

    private protected abstract void Extract(EvidenceField root, long id, List<object> rows);

    private protected static void Weakness(List<object> rows, long id, EvidenceField field,
        string? contributor = null, string? type = null, string? language = null, bool direct = false)
    {
        var value = direct ? field.Text() : field["value"].Text();
        if (value == null) { field.Warn("Missing weakness."); return; }
        rows.Add(new VulnerabilityWeakness
        {
            SourceRecordId = id, EvidencePath = field.Path, OriginalValue = value,
            CweId = System.Text.RegularExpressions.Regex.IsMatch(value, @"^CWE-[1-9][0-9]*\z") ? value : null,
            Contributor = contributor, MetricType = type, Language = language
        });
    }
}
