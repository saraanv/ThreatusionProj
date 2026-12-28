using System.Text.Json;
using ThreatusionProj.Application.Normalization;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Infrastructure.Normalization;

internal readonly struct EvidenceField
{
    private readonly NormalizationBatch _batch;
    private readonly CancellationToken _token;
    public JsonElement Value { get; }
    public string Path { get; }

    public EvidenceField(JsonElement value, string path, NormalizationBatch batch, CancellationToken token)
    {
        Value = value;
        Path = path;
        _batch = batch;
        _token = token;
    }

    public void Warn(string message)
    {
        if (_batch.Warnings.Count < 100) _batch.Warnings.Add($"{Path}: {message}");
    }

    public EvidenceField this[string key]
    {
        get
        {
            var item = default(JsonElement);
            if (Value.ValueKind == JsonValueKind.Object) Value.TryGetProperty(key, out item);
            return new EvidenceField(item, Path + "." + key, _batch, _token);
        }
    }

    public bool Missing => Value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined;

    public IEnumerable<EvidenceField> Items(bool strings = false)
    {
        if (Missing) yield break;
        if (Value.ValueKind != JsonValueKind.Array)
        {
            Warn("Expected an array.");
            yield break;
        }
        int index = 0;
        foreach (var item in Value.EnumerateArray())
        {
            _token.ThrowIfCancellationRequested();
            var field = new EvidenceField(item, $"{Path}[{index++}]", _batch, _token);
            if (!strings && item.ValueKind != JsonValueKind.Object)
                field.Warn("Expected an object.");
            else yield return field;
        }
    }

    public string? Text()
    {
        if (Missing) return null;
        if (Value.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(Value.GetString()))
            return Value.GetString();
        Warn("Expected nonempty text.");
        return null;
    }

    public bool? Flag()
    {
        if (Value.ValueKind is JsonValueKind.True or JsonValueKind.False) return Value.GetBoolean();
        if (!Missing) Warn("Expected a boolean.");
        return null;
    }

    public decimal? Score()
    {
        if (Value.ValueKind == JsonValueKind.Number && Value.TryGetDecimal(out var score)
            && score is >= 0 and <= 10 && decimal.Round(score, 2) == score &&
            (score != 0 || !Value.GetRawText().Split('e', 'E')[0].Any(c => c is >= '1' and <= '9')))
            return score;
        if (!Missing) Warn("Invalid score or precision.");
        return null;
    }

    public DateTimeOffset? Timestamp()
    {
        if (Value.ValueKind == JsonValueKind.String && Value.TryGetDateTime(out var date))
        {
            if (date.Kind == DateTimeKind.Unspecified)
                return new DateTimeOffset(date, TimeSpan.Zero);
            if (Value.TryGetDateTimeOffset(out var stamp)) return stamp.ToUniversalTime();
        }
        if (!Missing) Warn("Invalid timestamp.");
        return null;
    }
}
