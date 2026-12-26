using System.Text.Json;
using ThreatusionProj.Application.Interfaces.Services;
using ThreatusionProj.Application.DTOs.CisaKev;
using ThreatusionProj.Infrastructure.ExternalServices;

namespace ThreatusionProj.Infrastructure.ExternalServices.CisaKev;

public class CisaKevClient : ICisaKevClient
{
    private const string FeedUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    private readonly HttpClient _httpClient;
    private readonly IConfiguration _configuration;
    private readonly ILogger<CisaKevClient> _logger;

    public CisaKevClient(HttpClient httpClient, IConfiguration configuration, ILogger<CisaKevClient> logger)
    {
        _httpClient = httpClient;
        _configuration = configuration;
        _logger = logger;
    }

    public async Task<CisaKevFeed> GetFeedAsync(CancellationToken cancellationToken)
    {
        using var response = await HttpRetrySender.SendAsync(_httpClient,
            () => new HttpRequestMessage(HttpMethod.Get, FeedUrl),
            _configuration.GetValue("Ingestion:Http:MaximumAttempts", 3), _logger, cancellationToken);
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);
        var root = document.RootElement;
        var records = new List<CisaKevRecord>();
        foreach (var item in root.GetProperty("vulnerabilities").EnumerateArray())
        {
            var cveId = ReadString(item, "cveID");
            if (string.IsNullOrWhiteSpace(cveId)) continue;
            if (!DateOnly.TryParse(ReadString(item, "dateAdded"), out var dateAdded) ||
                !DateOnly.TryParse(ReadString(item, "dueDate"), out var dueDate)) continue;
            var cwes = item.TryGetProperty("cwes", out var cweArray) && cweArray.ValueKind == JsonValueKind.Array
                ? string.Join(", ", cweArray.EnumerateArray().Select(x => x.GetString())
                    .Where(x => !string.IsNullOrWhiteSpace(x))) : string.Empty;
            records.Add(new CisaKevRecord { CveId = cveId, VendorProject = ReadString(item, "vendorProject"),
                Product = ReadString(item, "product"), VulnerabilityName = ReadString(item, "vulnerabilityName"),
                DateAdded = dateAdded, ShortDescription = ReadString(item, "shortDescription"),
                RequiredAction = ReadString(item, "requiredAction"), DueDate = dueDate,
                KnownRansomwareCampaignUse = ReadString(item, "knownRansomwareCampaignUse"),
                Cwes = cwes, Notes = ReadString(item, "notes") });
        }
        return new CisaKevFeed { CatalogVersion = ReadString(root, "catalogVersion"), Records = records };
    }

    private static string ReadString(JsonElement element, string propertyName)
    {
        if (element.TryGetProperty(propertyName, out var value) && value.ValueKind == JsonValueKind.String)
            return value.GetString() ?? string.Empty;
        return string.Empty;
    }
}
