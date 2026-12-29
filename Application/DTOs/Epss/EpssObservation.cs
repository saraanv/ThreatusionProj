using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using ThreatusionProj.Application.Common.Validation;

namespace ThreatusionProj.Application.DTOs.Epss;

public sealed class EpssObservation
{
    public string RawJson { get; }
    public string CveId { get; }
    public DateOnly ScoreDate { get; }
    public decimal EpssScore { get; }
    public decimal Percentile { get; }

    public EpssObservation(JsonElement item, string requestedCve, DateOnly? requestedDate)
    {
        RawJson = item.GetRawText();
        if (item.ValueKind != JsonValueKind.Object ||
            item.EnumerateObject().GroupBy(p => p.Name).Any(group => group.Count() > 1))
            throw new JsonException();

        CveId = item.GetProperty("cve").GetString()?.ToUpperInvariant() ?? "";
        if (!ValidCve(CveId) || CveId != requestedCve ||
            !TryDate(item.GetProperty("date").GetString(), out var date) ||
            (requestedDate.HasValue && requestedDate != date))
            throw new JsonException();

        ScoreDate = date;
        EpssScore = Probability(item.GetProperty("epss"));
        Percentile = Probability(item.GetProperty("percentile"));
    }

    public static bool ValidCve(string id)
    {
        return CveIdValidator.IsValid(id);
    }

    public static bool TryDate(string? value, out DateOnly date)
    {
        return DateOnly.TryParseExact(value, "yyyy-MM-dd", CultureInfo.InvariantCulture,
            DateTimeStyles.None, out date);
    }

    private static decimal Probability(JsonElement value)
    {
        var text = value.ValueKind == JsonValueKind.String ? value.GetString() : value.GetRawText();
        if (text == null || !Regex.IsMatch(text, @"\A[01](\.[0-9]{1,10})?\z") ||
            !decimal.TryParse(text, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture,
                out var number) || number > 1)
            throw new JsonException();
        return number;
    }
}
