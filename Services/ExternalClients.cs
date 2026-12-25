using System.Text.Json;
using ThreatusionProj.Application;
using ThreatusionProj.Models;

namespace ThreatusionProj.Services;

public interface INvdClient
{
    Task<IReadOnlyList<CveDetails>> GetCveDetailsAsync(DateOnly startDate, DateOnly endDate, int resultsPerPage, CancellationToken cancellationToken);
}

public interface ICisaKevClient
{
    Task<(string CatalogVersion, IReadOnlyList<CisaKevRecord> Records)> GetFeedAsync(CancellationToken cancellationToken);
}

public sealed class CisaKevClient(HttpClient httpClient) : ICisaKevClient
{
    private const string FeedUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

    public async Task<(string CatalogVersion, IReadOnlyList<CisaKevRecord> Records)> GetFeedAsync(CancellationToken cancellationToken)
    {
        using var response = await httpClient.GetAsync(FeedUrl, cancellationToken);
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);
        var root = document.RootElement;
        var version = ReadString(root, "catalogVersion");
        var records = new List<CisaKevRecord>();
        foreach (var item in root.GetProperty("vulnerabilities").EnumerateArray())
        {
            var cveId = ReadString(item, "cveID");
            if (string.IsNullOrWhiteSpace(cveId)) continue;
            if (!DateOnly.TryParse(ReadString(item, "dateAdded"), out var dateAdded) ||
                !DateOnly.TryParse(ReadString(item, "dueDate"), out var dueDate)) continue;
            var cwes = item.TryGetProperty("cwes", out var cweArray) && cweArray.ValueKind == JsonValueKind.Array
                ? string.Join(", ", cweArray.EnumerateArray().Select(x => x.GetString()).Where(x => !string.IsNullOrWhiteSpace(x)))
                : string.Empty;
            records.Add(new CisaKevRecord(cveId, ReadString(item, "vendorProject"), ReadString(item, "product"),
                ReadString(item, "vulnerabilityName"), dateAdded, ReadString(item, "shortDescription"),
                ReadString(item, "requiredAction"), dueDate, ReadString(item, "knownRansomwareCampaignUse"),
                cwes, ReadString(item, "notes")));
        }
        return (version, records);
    }

    private static string ReadString(JsonElement element, string propertyName) =>
        element.TryGetProperty(propertyName, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? string.Empty : string.Empty;
}
