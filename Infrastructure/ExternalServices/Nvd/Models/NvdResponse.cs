using System.Text.Json;
using System.Text.Json.Serialization;

namespace ThreatusionProj.Infrastructure.ExternalServices.Nvd.Models;

public sealed class NvdResponse
{
    [JsonPropertyName("resultsPerPage")]
    public int ResultsPerPage { get; set; }

    [JsonPropertyName("startIndex")]
    public int StartIndex { get; set; }

    [JsonPropertyName("totalResults")]
    public int TotalResults { get; set; }

    [JsonPropertyName("format")]
    public string? Format { get; set; }

    [JsonPropertyName("version")]
    public string? Version { get; set; }

    [JsonPropertyName("timestamp")]
    public string? Timestamp { get; set; }

    [JsonPropertyName("vulnerabilities")]
    public List<NvdVulnerabilityItem> Vulnerabilities { get; set; } = [];

    [JsonExtensionData]
    public Dictionary<string, JsonElement>? AdditionalFields { get; set; }
}

public sealed class NvdVulnerabilityItem
{
    [JsonPropertyName("cve")]
    public JsonElement Cve { get; set; }

    [JsonExtensionData]
    public Dictionary<string, JsonElement>? AdditionalFields { get; set; }
}
