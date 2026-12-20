using System.Net.Http;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Services;

public class CisaKevImportService
{
    private readonly HttpClient _httpClient;
    private readonly ThreatFusionDbContext _db;

    private const string FeedUrl =
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

    public CisaKevImportService(
        HttpClient httpClient,
        ThreatFusionDbContext db)
    {
        _httpClient = httpClient;
        _db = db;
    }

    public async Task<object> ImportAsync(
        CancellationToken cancellationToken = default)
    {
        using var response = await _httpClient.GetAsync(
            FeedUrl,
            cancellationToken);

        response.EnsureSuccessStatusCode();

        await using var stream =
            await response.Content.ReadAsStreamAsync(
                cancellationToken);

        using var document = await JsonDocument.ParseAsync(
            stream,
            cancellationToken: cancellationToken);

        var root = document.RootElement;

        var version = root.GetProperty("catalogVersion")
            .GetString() ?? string.Empty;

        var records = root.GetProperty("vulnerabilities")
            .EnumerateArray()
            .ToList();

        var cveIds = records
            .Select(x => x.GetProperty("cveID").GetString())
            .Where(x => !string.IsNullOrWhiteSpace(x))
            .Select(x => x!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var existingEntries = await _db.CisaKevEntries
            .Where(x => cveIds.Contains(x.CveId))
            .ToDictionaryAsync(
                x => x.CveId,
                StringComparer.OrdinalIgnoreCase,
                cancellationToken);

        var vulnerabilityIds = await _db.Vulnerabilities
            .Where(x => cveIds.Contains(x.CveId))
            .Select(x => new { x.Id, x.CveId })
            .ToDictionaryAsync(
                x => x.CveId,
                x => x.Id,
                StringComparer.OrdinalIgnoreCase,
                cancellationToken);

        var now = DateTimeOffset.UtcNow;
        var added = 0;
        var updated = 0;
        var matched = 0;

        foreach (var item in records)
        {
            var cveId = item.GetProperty("cveID").GetString();

            if (string.IsNullOrWhiteSpace(cveId))
                continue;

            var entryExists = existingEntries.TryGetValue(
                cveId, out var entry);

            if (!entryExists)
            {
                entry = new CisaKevEntry
                {
                    CveId = cveId
                };

                _db.CisaKevEntries.Add(entry);
                existingEntries.Add(cveId, entry);
                added++;
            }
            else
            {
                updated++;
            }

            entry!.VendorProject = ReadString(item, "vendorProject");
            entry.Product = ReadString(item, "product");
            entry.VulnerabilityName =
                ReadString(item, "vulnerabilityName");
            entry.ShortDescription =
                ReadString(item, "shortDescription");
            entry.RequiredAction =
                ReadString(item, "requiredAction");
            entry.KnownRansomwareCampaignUse =
                ReadString(item, "knownRansomwareCampaignUse");
            entry.Notes = ReadString(item, "notes");
            entry.CatalogVersion = version;
            entry.RetrievedAtUtc = now;

            entry.DateAdded = DateOnly.Parse(
                ReadString(item, "dateAdded"));

            entry.DueDate = DateOnly.Parse(
                ReadString(item, "dueDate"));

            entry.Cwes = item.TryGetProperty("cwes", out var cwes)
                && cwes.ValueKind == JsonValueKind.Array
                    ? string.Join(", ",
                        cwes.EnumerateArray()
                            .Select(x => x.GetString())
                            .Where(x => !string.IsNullOrWhiteSpace(x)))
                    : string.Empty;

            if (vulnerabilityIds.TryGetValue(
                    cveId, out var vulnerabilityId))
            {
                entry.VulnerabilityId = vulnerabilityId;
                matched++;
            }
            else
            {
                entry.VulnerabilityId = null;
            }
        }

        await _db.SaveChangesAsync(cancellationToken);

        return new
        {
            message = "CISA KEV import completed.",
            catalogVersion = version,
            fetched = records.Count,
            added,
            updated,
            matchedWithNvd = matched
        };
    }

    private static string ReadString(
        JsonElement element,
        string propertyName)
    {
        if (!element.TryGetProperty(propertyName, out var value))
            return string.Empty;

        return value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? string.Empty
            : string.Empty;
    }
}
