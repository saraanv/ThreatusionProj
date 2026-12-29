using System.Globalization;
using System.Text.Json;
using ThreatusionProj.Infrastructure.ExternalServices.Nvd.Models;
using ThreatusionProj.Application.DTOs.Nvd;
using ThreatusionProj.Application.Interfaces.Services;
using ThreatusionProj.Application.Common.Exceptions;
using ThreatusionProj.Application.Common.Validation;
using ThreatusionProj.Infrastructure.ExternalServices;
using System.Linq;

namespace ThreatusionProj.Infrastructure.ExternalServices.Nvd;

public class NvdClient : INvdClient
{
    private readonly HttpClient _httpClient;
    private readonly IConfiguration _configuration;
    private readonly ILogger<NvdClient> _logger;

    public NvdClient(
        HttpClient httpClient,
        IConfiguration configuration,
        ILogger<NvdClient> logger)
    {
        _httpClient = httpClient;
        _configuration = configuration;
        _logger = logger;
    }

    public async Task<string> GetRecentCvesAsync(
        DateOnly startDate,
        DateOnly endDate,
        int resultsPerPage,
        int startIndex = 0,
        CancellationToken cancellationToken = default)
    {
        var start = Uri.EscapeDataString(
            startDate.ToString(
                "yyyy-MM-dd", CultureInfo.InvariantCulture)
            + "T00:00:00.000");

        var end = Uri.EscapeDataString(
            endDate.ToString(
                "yyyy-MM-dd", CultureInfo.InvariantCulture)
            + "T23:59:59.999");

        var endpoint =
            $"cves/2.0?pubStartDate={start}" +
            $"&pubEndDate={end}" +
            $"&resultsPerPage={resultsPerPage}" +
            $"&startIndex={startIndex}";

        return await SendAsync(endpoint, cancellationToken);
    }

    private async Task<string> SendAsync(string endpoint, CancellationToken cancellationToken)
    {
        var apiKey = _configuration["Nvd:ApiKey"];
        if (string.IsNullOrWhiteSpace(apiKey)) apiKey = _configuration["NVD_API_KEY"];
        if (string.IsNullOrWhiteSpace(apiKey))
            throw new NvdConfigurationException("NVD API Key is not configured.");

        using var response = await HttpRetrySender.SendAsync(_httpClient, () =>
        {
            var request = new HttpRequestMessage(HttpMethod.Get, endpoint);
            request.Headers.Add("apiKey", apiKey);
            return request;
        }, _configuration.GetValue("Ingestion:Http:MaximumAttempts", 3), _logger, cancellationToken);

        response.EnsureSuccessStatusCode();

        return await response.Content.ReadAsStringAsync(cancellationToken);
    }

    public async Task<NvdPageDto> GetByCveIdAsync(string cveId, CancellationToken cancellationToken)
    {
        var target = cveId.Trim().ToUpperInvariant();
        if (!CveIdValidator.IsValid(target)) throw new ArgumentException(nameof(cveId));
        var json = await SendAsync("cves/2.0?cveId=" + Uri.EscapeDataString(target), cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            var items = root.GetProperty("vulnerabilities");
            var count = items.GetArrayLength();
            if (HasDuplicateFields(root) || count > 1 || root.GetProperty("totalResults").GetInt32() != count ||
                root.GetProperty("startIndex").GetInt32() != 0 ||
                (root.TryGetProperty("resultsPerPage", out var size) && size.GetInt32() < count))
                throw new JsonException();
            if (count == 0) return new NvdPageDto();

            var cve = items[0].GetProperty("cve");
            if (HasDuplicateFields(items[0]) || HasDuplicateFields(cve) ||
                !string.Equals(cve.GetProperty("id").GetString(), target, StringComparison.OrdinalIgnoreCase) ||
                !DateTime.TryParse(cve.GetProperty("published").GetString(), CultureInfo.InvariantCulture,
                    DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out _))
                throw new JsonException();

            var model = root.Deserialize<NvdResponse>() ?? throw new JsonException();
            return new NvdPageDto { TotalResults = 1, Cves = ParseCveDetails(model) };
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or
            KeyNotFoundException or FormatException or OverflowException)
        {
            throw new HttpRequestException("Invalid targeted NVD response.");
        }
    }

    private static bool HasDuplicateFields(JsonElement element)
    {
        return element.EnumerateObject().GroupBy(p => p.Name).Any(group => group.Count() > 1);
    }

    public async Task<NvdResponse> GetRecentCvesAsModelAsync(
        DateOnly startDate,
        DateOnly endDate,
        int resultsPerPage,
        int startIndex = 0,
        CancellationToken cancellationToken = default)
    {
        var json = await GetRecentCvesAsync(
            startDate,
            endDate,
            resultsPerPage, startIndex, cancellationToken);

        var result = JsonSerializer.Deserialize<NvdResponse>(json);

        if (result is null)
        {
            throw new InvalidOperationException(
                "NVD returned an empty or invalid response.");
        }

        return result;
    }


    public async Task<CveDetails> GetFirstCveDetailsAsync(
        DateOnly startDate,
        DateOnly endDate,
        int resultsPerPage)
    {
        var response = await GetRecentCvesAsModelAsync(
            startDate,
            endDate,
            resultsPerPage);
        if (response.Vulnerabilities.Count == 0)
        {
            return new CveDetails
            {
                Id = null,
                Description = "No CVEs found."
            };
        }

        var cve = response.Vulnerabilities[0].Cve;

        var id = cve.GetProperty("id").GetString();
        var published = cve.GetProperty("published").GetString();
        var status = cve.GetProperty("vulnStatus").GetString();

        // Extract English description
        string? description = null;

        if (cve.TryGetProperty("descriptions", out var descriptions))
        {
            foreach (var item in descriptions.EnumerateArray())
            {
                if (item.TryGetProperty("lang", out var lang) &&
                    lang.GetString() == "en" &&
                    item.TryGetProperty("value", out var value))
                {
                    description = value.GetString();
                    break;
                }
            }
        }

        // Extract reference URLs
        var referenceUrls = new List<string>();

        if (cve.TryGetProperty("references", out var references))
        {
            foreach (var reference in references.EnumerateArray())
            {
                if (reference.TryGetProperty("url", out var url))
                {
                    var referenceUrl = url.GetString();

                    if (!string.IsNullOrWhiteSpace(referenceUrl))
                    {
                        referenceUrls.Add(referenceUrl);
                    }
                }
            }
        }

        var referenceCount = referenceUrls.Count;

        // Extract CVSS v3.1 score and severity
        double? cvssScore = null;
        string? cvssSeverity = null;

        if (cve.TryGetProperty("metrics", out var metrics) &&
            metrics.TryGetProperty("cvssMetricV31", out var cvssMetrics) &&
            cvssMetrics.ValueKind == System.Text.Json.JsonValueKind.Array &&
            cvssMetrics.GetArrayLength() > 0 &&
            cvssMetrics[0].TryGetProperty("cvssData", out var cvssData))
        {
            if (cvssData.TryGetProperty("baseScore", out var baseScore) &&
                baseScore.ValueKind == System.Text.Json.JsonValueKind.Number)
            {
                cvssScore = baseScore.GetDouble();
            }

            if (cvssData.TryGetProperty("baseSeverity", out var severity))
            {
                cvssSeverity = severity.GetString();
            }
        }


        return new CveDetails
        {
            Id = id,
            Published = published,
            Status = status,
            Description = description,
            References = referenceUrls,
            ReferenceCount = referenceCount,
            CvssScore = cvssScore,
            CvssSeverity = cvssSeverity
        };
    }


    public async Task<List<CveDetails>> GetCveDetailsAsync(
        DateOnly startDate,
        DateOnly endDate,
        int resultsPerPage)
    {
        var response = await GetRecentCvesAsModelAsync(
            startDate,
            endDate,
            resultsPerPage);

        return ParseCveDetails(response);
    }

    public async Task<IReadOnlyList<CveDetails>> GetPageAsync(
        DateOnly startDate, DateOnly endDate, int resultsPerPage, CancellationToken cancellationToken)
    {
        var response = await GetRecentCvesAsModelAsync(
            startDate, endDate, resultsPerPage, 0, cancellationToken);
        return ParseCveDetails(response);
    }

    public async Task<NvdPageDto> GetPageAtIndexAsync(DateOnly startDate, DateOnly endDate,
        int resultsPerPage, int startIndex, CancellationToken cancellationToken)
    {
        var response = await GetRecentCvesAsModelAsync(startDate, endDate,
            resultsPerPage, startIndex, cancellationToken);
        return new NvdPageDto { StartIndex = response.StartIndex,
            TotalResults = response.TotalResults, Cves = ParseCveDetails(response) };
    }

    private static List<CveDetails> ParseCveDetails(NvdResponse response)
    {

        var results = new List<CveDetails>();


        foreach (var item in response.Vulnerabilities)
        {
            var cve = item.Cve;

            var id = cve.TryGetProperty("id", out var idElement)
                ? idElement.GetString()
                : null;

            var published = cve.TryGetProperty("published", out var publishedElement)
                ? publishedElement.GetString()
                : null;

            var status = cve.TryGetProperty("vulnStatus", out var statusElement)
                ? statusElement.GetString()
                : null;

            // Extract English description
            string? description = null;

            if (cve.TryGetProperty("descriptions", out var descriptions) &&
                descriptions.ValueKind == System.Text.Json.JsonValueKind.Array)
            {
                foreach (var desc in descriptions.EnumerateArray())
                {
                    if (desc.TryGetProperty("lang", out var lang) &&
                        lang.GetString() == "en" &&
                        desc.TryGetProperty("value", out var value))
                    {
                        description = value.GetString();
                        break;
                    }
                }
            }

            // Extract reference URLs
            var referenceUrls = new List<string>();

            if (cve.TryGetProperty("references", out var references) &&
                references.ValueKind == System.Text.Json.JsonValueKind.Array)
            {
                foreach (var reference in references.EnumerateArray())
                {
                    if (reference.TryGetProperty("url", out var url))
                    {
                        var urlValue = url.GetString();

                        if (!string.IsNullOrWhiteSpace(urlValue))
                        {
                            referenceUrls.Add(urlValue);
                        }
                    }
                }
            }

            // Extract CVSS v3.1 score and severity
            double? cvssScore = null;
            string? cvssSeverity = null;

            if (cve.TryGetProperty("metrics", out var metrics) &&
                metrics.TryGetProperty("cvssMetricV31", out var cvssMetrics) &&
                cvssMetrics.ValueKind == System.Text.Json.JsonValueKind.Array &&
                cvssMetrics.GetArrayLength() > 0 &&
                cvssMetrics[0].TryGetProperty("cvssData", out var cvssData))
            {
                if (cvssData.TryGetProperty("baseScore", out var baseScore) &&
                    baseScore.ValueKind == System.Text.Json.JsonValueKind.Number)
                {
                    cvssScore = baseScore.GetDouble();
                }

                if (cvssData.TryGetProperty("baseSeverity", out var severity))
                {
                    cvssSeverity = severity.GetString();
                }
            }

            var details = new CveDetails
            {
                Id = id,
                Published = published,
                Status = status,
                Description = description,
                References = referenceUrls,
                ReferenceCount = referenceUrls.Count,
                CvssScore = cvssScore,
                CvssSeverity = cvssSeverity,
                RawJson = cve.Clone()
            };

            results.Add(details);
        }


        return results;
    }

    public async Task<IReadOnlyList<CveDetails>> GetCveDetailsAsync(
        DateOnly startDate, DateOnly endDate, int resultsPerPage, CancellationToken cancellationToken)
    {
        var all = new List<CveDetails>();
        for (var index = 0; ; index += resultsPerPage)
        {
            var response = await GetRecentCvesAsModelAsync(startDate, endDate, resultsPerPage, index, cancellationToken);
            all.AddRange(ParseCveDetails(response));
            if (response.Vulnerabilities.Count == 0 || index + response.Vulnerabilities.Count >= response.TotalResults)
                break;
        }
        return all;
    }


    public async Task<List<NvdCveRecord>> GetRawCveRecordsAsync(
        DateOnly startDate,
        DateOnly endDate,
        int resultsPerPage)
    {
        var response = await GetRecentCvesAsModelAsync(
            startDate,
            endDate,
            resultsPerPage);

        var results = new List<NvdCveRecord>();

        foreach (var item in response.Vulnerabilities)
        {
            var cve = item.Cve;

            var id = cve.TryGetProperty("id", out var idElement)
                ? idElement.GetString()
                : null;

            var published = cve.TryGetProperty(
                "published", out var publishedElement)
                ? publishedElement.GetString()
                : null;

            results.Add(new NvdCveRecord
            {
                CveId = id,
                Published = published,
                RawJson = cve.Clone()
            });
        }

        return results;
    }
}
