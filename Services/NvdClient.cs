using System.Globalization;
using System.Text.Json;
using ThreatusionProj.Models;
namespace ThreatusionProj.Services;

public class NvdClient
{
    private readonly HttpClient _httpClient;
    private readonly IConfiguration _configuration;

    public NvdClient(
        HttpClient httpClient,
        IConfiguration configuration)
    {
        _httpClient = httpClient;
        _configuration = configuration;
    }

    public async Task<string> GetRecentCvesAsync(
        DateOnly startDate,
        DateOnly endDate,
        int resultsPerPage)
    {
        var apiKey = _configuration["Nvd:ApiKey"];

        if (string.IsNullOrWhiteSpace(apiKey))
        {
            throw new InvalidOperationException(
                "NVD API Key is not configured.");
        }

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
            $"&resultsPerPage={resultsPerPage}";

        using var request = new HttpRequestMessage(
            HttpMethod.Get, endpoint);

        request.Headers.Add("apiKey", apiKey);

        using var response = await _httpClient.SendAsync(request);

        response.EnsureSuccessStatusCode();

        return await response.Content.ReadAsStringAsync();
    }
    
    public async Task<NvdResponse> GetRecentCvesAsModelAsync(
        DateOnly startDate,
        DateOnly endDate,
        int resultsPerPage)
    {
        var json = await GetRecentCvesAsync(
            startDate,
            endDate,
            resultsPerPage);

        var result = JsonSerializer.Deserialize<NvdResponse>(json);

        if (result is null)
        {
            throw new InvalidOperationException(
                "NVD returned an empty or invalid response.");
        }

        return result;
    }
}